//! The trusted host separately authenticates the directory and its scope and
//! refuses stale proofs. Wire data never establishes authorization.

use crate::{Denied, Result, SUITE};
use openmls::prelude::{BasicCredential, Credential, MlsGroup, Sender};
use std::collections::{BTreeMap, BTreeSet};

const MAX_PEERS: usize = 4096;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Peer {
    pub device: [u8; 32],
    pub key: [u8; 32],
}

fn credential(peer: Peer) -> Credential {
    Credential::from(BasicCredential::new(peer.device.to_vec()))
}

pub fn check_peers(peers: &[Peer], local: Peer) -> Result<()> {
    if peers.is_empty() || peers.len() > MAX_PEERS {
        return Err(Denied);
    }

    let mut devices = BTreeSet::<[u8; 32]>::new();
    let mut keys = BTreeSet::<[u8; 32]>::new();
    let mut found_local = false;
    for &peer in peers {
        if peer.device == [0; 32]
            || peer.key == [0; 32]
            || !devices.insert(peer.device)
            || !keys.insert(peer.key)
        {
            return Err(Denied);
        }
        found_local |= peer == local;
    }
    if !found_local {
        return Err(Denied);
    }
    Ok(())
}

pub fn match_group(
    group: &MlsGroup,
    id: &[u8; 32],
    epoch: u64,
    peers: &[Peer],
    local: Peer,
) -> Result<()> {
    check_peers(peers, local)?;
    if !group.is_active()
        || id == &[0; 32]
        || group.group_id().as_slice() != id
        || group.epoch().as_u64() != epoch
        || group.ciphersuite() != SUITE
        || group.pending_commit().is_some()
        || group.pending_proposals().next().is_some()
    {
        return Err(Denied);
    }

    let leaf = group.own_leaf_node().ok_or(Denied)?;
    if leaf.credential() != &credential(local) || leaf.signature_key().as_slice() != local.key {
        return Err(Denied);
    }

    let mut remaining: BTreeMap<[u8; 32], Peer> =
        peers.iter().map(|&peer| (peer.key, peer)).collect();
    for member in group.members().take(peers.len() + 1) {
        let key: [u8; 32] = member.signature_key.as_slice().try_into().map_err(|_| Denied)?;
        let peer = remaining.remove(&key).ok_or(Denied)?;
        if member.credential != credential(peer) {
            return Err(Denied);
        }
    }
    if !remaining.is_empty() {
        return Err(Denied);
    }
    Ok(())
}

/// The host must independently authorize `wanted` for the message scope.
pub fn sender(group: &MlsGroup, who: &Sender, wanted: Peer) -> Result<()> {
    let Sender::Member(index) = who else {
        return Err(Denied);
    };
    if wanted.device == [0; 32] || wanted.key == [0; 32] {
        return Err(Denied);
    }

    let mut found = false;
    for (position, member) in group.members().take(MAX_PEERS + 1).enumerate() {
        if position == MAX_PEERS {
            return Err(Denied);
        }
        if member.index == *index {
            if found
                || member.signature_key.as_slice() != wanted.key
                || member.credential != credential(wanted)
            {
                return Err(Denied);
            }
            found = true;
        }
    }
    if !found {
        return Err(Denied);
    }
    Ok(())
}
