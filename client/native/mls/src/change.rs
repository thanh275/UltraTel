use crate::{
    roster::{self, Peer},
    Denied, Device, Result, SUITE,
};
use ::tls_codec::{Deserialize as _, Serialize as _};
use openmls::prelude::*;
use openmls_traits::OpenMlsProvider;
use std::collections::BTreeSet;

const MAX_KEY_PACKAGE: usize = 64 * 1024;
const MAX_MESSAGE: usize = 8 * 1024 * 1024;

fn encode(message: MlsMessageOut) -> Result<Vec<u8>> {
    let bytes = message.tls_serialize_detached().map_err(|_| Denied)?;
    if bytes.is_empty() || bytes.len() > MAX_MESSAGE {
        return Err(Denied);
    }
    Ok(bytes)
}

impl Device {
    /// Use only for a serialized, preauthorized directory transition with a fresh
    /// Device per exclusive OS vault transaction. Discard the provider on failure.
    /// The host must durably seal state and the outbox in one atomic vault CAS
    /// before returning output. Never retry ambiguous writes or send messages
    /// until the sequencer accepts the transition.
    pub(crate) fn change(
        &mut self,
        id: [u8; 32],
        epoch: u64,
        before: &[Peer],
        after: &[Peer],
        target: Peer,
        add: Option<&[u8]>,
    ) -> Result<(Vec<u8>, Option<Vec<u8>>)> {
        let local = Peer {
            device: self.identity,
            key: self.public_key()?,
        };
        if id == [0; 32] || target.device == local.device || target.key == local.key {
            return Err(Denied);
        }
        let next_epoch = epoch.checked_add(1).ok_or(Denied)?;
        let mut group = MlsGroup::load(self.provider.storage(), &GroupId::from_slice(&id))
            .map_err(|_| Denied)?
            .ok_or(Denied)?;
        roster::match_group(&group, &id, epoch, before, local)?;
        roster::check_peers(after, local)?;

        let mut expected: BTreeSet<Peer> = before.iter().copied().collect();
        let changed = if add.is_some() {
            expected.insert(target)
        } else {
            expected.remove(&target)
        };
        if !changed || expected != after.iter().copied().collect::<BTreeSet<Peer>>() {
            return Err(Denied);
        }

        let credential = Credential::from(BasicCredential::new(target.device.to_vec()));
        let (commit, welcome) = match add {
            Some(bytes) => {
                if bytes.is_empty() || bytes.len() > MAX_KEY_PACKAGE {
                    return Err(Denied);
                }
                let kp = KeyPackageIn::tls_deserialize_exact(bytes)
                    .map_err(|_| Denied)?
                    .validate(self.provider.crypto(), ProtocolVersion::Mls10)
                    .map_err(|_| Denied)?;
                if kp.ciphersuite() != SUITE
                    || kp.leaf_node().credential() != &credential
                    || kp.leaf_node().signature_key().as_slice() != target.key
                {
                    return Err(Denied);
                }
                let (commit, welcome, _) = group
                    .add_members(&self.provider, &self.signer, &[kp])
                    .map_err(|_| Denied)?;
                (commit, Some(welcome))
            }
            None => {
                let index = group
                    .members()
                    .find(|member| {
                        member.credential == credential
                            && member.signature_key.as_slice() == target.key
                    })
                    .ok_or(Denied)?
                    .index;
                let (commit, welcome, _) = group
                    .remove_members(&self.provider, &self.signer, &[index])
                    .map_err(|_| Denied)?;
                if welcome.is_some() {
                    return Err(Denied);
                }
                (commit, None)
            }
        };
        let commit = encode(commit)?;
        let welcome = welcome.map(encode).transpose()?;
        group.merge_pending_commit(&self.provider).map_err(|_| Denied)?;
        roster::match_group(&group, &id, next_epoch, after, local)?;
        Ok((commit, welcome))
    }
}
