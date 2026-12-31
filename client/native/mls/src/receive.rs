use crate::{
    roster::{self, Peer},
    Denied, Device, Result, SUITE,
};
use ::tls_codec::{Deserialize as _, Serialize as _};
use openmls::prelude::*;
use openmls_traits::OpenMlsProvider;

fn decode(wire: &[u8]) -> Result<MlsMessageIn> {
    if !(1..=8 * 1024 * 1024).contains(&wire.len()) {
        return Err(Denied);
    }
    let version = ProtocolVersion::Mls10
        .tls_serialize_detached()
        .map_err(|_| Denied)?;
    if !wire.starts_with(&version) {
        return Err(Denied);
    }
    MlsMessageIn::tls_deserialize_exact(wire).map_err(|_| Denied)
}

impl Device {
    pub(crate) fn join(
        &mut self,
        id: [u8; 32],
        epoch: u64,
        peers: &[Peer],
        author: Peer,
        wire: &[u8],
    ) -> Result<()> {
        let local = Peer {
            device: self.identity,
            key: self.public_key()?,
        };
        roster::check_peers(peers, local)?;
        if id == [0; 32] || epoch == 0 || author == local || !peers.contains(&author) {
            return Err(Denied);
        }
        let gid = GroupId::from_slice(&id);
        if MlsGroup::load(self.provider.storage(), &gid)
            .map_err(|_| Denied)?
            .is_some()
        {
            return Err(Denied);
        }
        let MlsMessageBodyIn::Welcome(welcome) = decode(wire)?.extract() else {
            return Err(Denied);
        };
        if welcome.ciphersuite() != SUITE {
            return Err(Denied);
        }
        let config = MlsGroupJoinConfig::builder()
            .wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
            .max_past_epochs(0)
            .use_ratchet_tree_extension(true)
            .build();
        let staged = StagedWelcome::new_from_welcome(&self.provider, &config, welcome, None)
            .map_err(|_| Denied)?;
        let sender = staged.welcome_sender().map_err(|_| Denied)?;
        let credential = Credential::from(BasicCredential::new(author.device.to_vec()));
        if sender.credential() != &credential || sender.signature_key().as_slice() != author.key {
            return Err(Denied);
        }
        let group = staged.into_group(&self.provider).map_err(|_| Denied)?;
        roster::match_group(&group, &id, epoch, peers, local)
    }

    pub(crate) fn apply_commit(
        &mut self,
        id: [u8; 32],
        epoch: u64,
        before: &[Peer],
        after: &[Peer],
        author: Peer,
        wire: &[u8],
    ) -> Result<()> {
        let next_epoch = epoch.checked_add(1).ok_or(Denied)?;
        let local = Peer {
            device: self.identity,
            key: self.public_key()?,
        };
        if id == [0; 32] || author == local {
            return Err(Denied);
        }
        roster::check_peers(after, local)?;
        let gid = GroupId::from_slice(&id);
        let mut group = MlsGroup::load(self.provider.storage(), &gid)
            .map_err(|_| Denied)?
            .ok_or(Denied)?;
        roster::match_group(&group, &id, epoch, before, local)?;
        if !before.contains(&author) {
            return Err(Denied);
        }
        let message = decode(wire)?;
        if message.wire_format() != WireFormat::PrivateMessage {
            return Err(Denied);
        }
        let protocol = message.try_into_protocol_message().map_err(|_| Denied)?;
        if protocol.group_id() != &gid
            || protocol.epoch().as_u64() != epoch
            || protocol.content_type() != ContentType::Commit
        {
            return Err(Denied);
        }
        let processed = group
            .process_message(&self.provider, protocol)
            .map_err(|_| Denied)?;
        roster::sender(&group, processed.sender(), author)?;
        let ProcessedMessageContent::StagedCommitMessage(staged) = processed.into_content() else {
            return Err(Denied);
        };
        group
            .merge_staged_commit(&self.provider, *staged)
            .map_err(|_| Denied)?;
        roster::match_group(&group, &id, next_epoch, after, local)
    }
}
