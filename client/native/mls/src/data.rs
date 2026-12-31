//! The host authenticates the current roster, epoch and public AAD binding
//! purpose, account generation, room, reference and part index. Use one fresh
//! Device per exclusive vault transaction. Discard it on failure and durably
//! seal state before releasing output. Never retry an ambiguous write.

use crate::{
    roster::{self, Peer},
    Denied, Device, Result,
};
use ::tls_codec::{Deserialize as _, Serialize as _};
use openmls::prelude::*;
use openmls_traits::OpenMlsProvider;
use zeroize::Zeroizing;

const MAX_AAD: usize = 1024;
const MAX_BODY: usize = 1024 * 1024;
const MAX_WIRE: usize = 2 * MAX_BODY;

impl Device {
    fn data_group(
        &self,
        id: &[u8; 32],
        epoch: u64,
        peers: &[Peer],
        aad: &[u8],
    ) -> Result<(MlsGroup, Peer)> {
        if id == &[0; 32] || peers.len() < 2 || aad.is_empty() || aad.len() > MAX_AAD {
            return Err(Denied);
        }
        let local = Peer {
            device: self.identity,
            key: self.public_key()?,
        };
        let group = MlsGroup::load(self.provider.storage(), &GroupId::from_slice(id))
            .map_err(|_| Denied)?
            .ok_or(Denied)?;
        roster::match_group(&group, id, epoch, peers, local)?;
        Ok((group, local))
    }

    pub(crate) fn seal(
        &mut self,
        id: [u8; 32],
        epoch: u64,
        peers: &[Peer],
        aad: &[u8],
        body: &[u8],
    ) -> Result<Vec<u8>> {
        if body.is_empty() || body.len() > MAX_BODY {
            return Err(Denied);
        }
        let (mut group, local) = self.data_group(&id, epoch, peers, aad)?;
        group.set_aad(aad.to_vec());
        let message = group
            .create_message(&self.provider, &self.signer, body)
            .map_err(|_| Denied)?;
        let wire = message.tls_serialize_detached().map_err(|_| Denied)?;
        if wire.is_empty() || wire.len() > MAX_WIRE {
            return Err(Denied);
        }
        roster::match_group(&group, &id, epoch, peers, local)?;
        Ok(wire)
    }

    pub(crate) fn open(
        &mut self,
        id: [u8; 32],
        epoch: u64,
        peers: &[Peer],
        author: Peer,
        aad: &[u8],
        wire: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>> {
        if wire.is_empty() || wire.len() > MAX_WIRE {
            return Err(Denied);
        }
        let (mut group, local) = self.data_group(&id, epoch, peers, aad)?;
        if author == local || !peers.contains(&author) {
            return Err(Denied);
        }
        let message = MlsMessageIn::tls_deserialize_exact(wire).map_err(|_| Denied)?;
        if message.wire_format() != WireFormat::PrivateMessage {
            return Err(Denied);
        }
        let protocol = message.try_into_protocol_message().map_err(|_| Denied)?;
        if protocol.group_id() != group.group_id()
            || protocol.epoch().as_u64() != epoch
            || protocol.content_type() != ContentType::Application
        {
            return Err(Denied);
        }
        let processed = group
            .process_message(&self.provider, protocol)
            .map_err(|_| Denied)?;
        let credential = Credential::from(BasicCredential::new(author.device.to_vec()));
        let authenticated = processed.aad() == aad && processed.credential() == &credential;
        let sender = roster::sender(&group, processed.sender(), author);
        let ProcessedMessageContent::ApplicationMessage(data) = processed.into_content() else {
            return Err(Denied);
        };
        let body = Zeroizing::new(data.into_bytes());
        sender?;
        if !authenticated || body.is_empty() || body.len() > MAX_BODY {
            return Err(Denied);
        }
        roster::match_group(&group, &id, epoch, peers, local)?;
        Ok(body)
    }
}
