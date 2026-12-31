//! Exclusive transactions for the authenticated native OS host only.
//! Never retry an ambiguous commit or expose vault state outside the host.

use crate::{roster::Peer, store, Denied, Device, Result, SUITE};
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
use openmls_traits::OpenMlsProvider;
use zeroize::Zeroizing;

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Purpose {
    Message = 1,
    Draft = 2,
    FileChunk = 3,
    Voice = 4,
}

#[derive(Clone, Copy)]
pub struct Context {
    pub purpose: Purpose,
    pub generation: u64,
    pub reference: [u8; 32],
    pub index: u32,
    pub count: u32,
}

impl Context {
    fn aad(self, id: &[u8; 32], epoch: u64) -> Result<Zeroizing<Vec<u8>>> {
        const DOMAIN: &[u8] = b"UTMLS-APP\0\x01";
        if *id == [0; 32]
            || self.generation == 0
            || self.reference == [0; 32]
            || self.count == 0
            || self.index >= self.count
        {
            return Err(Denied);
        }
        let mut aad = Zeroizing::new(Vec::new());
        aad.try_reserve_exact(DOMAIN.len() + 1 + 32 + 8 + 8 + 32 + 4 + 4)
            .map_err(|_| Denied)?;
        aad.extend_from_slice(DOMAIN);
        aad.push(self.purpose as u8);
        aad.extend_from_slice(id);
        aad.extend_from_slice(&epoch.to_be_bytes());
        aad.extend_from_slice(&self.generation.to_be_bytes());
        aad.extend_from_slice(&self.reference);
        aad.extend_from_slice(&self.index.to_be_bytes());
        aad.extend_from_slice(&self.count.to_be_bytes());
        Ok(aad)
    }
}

pub enum Operation<'a> {
    KeyPackage,
    Create {
        id: [u8; 32],
    },
    Seal {
        id: [u8; 32],
        epoch: u64,
        peers: &'a [Peer],
        context: Context,
        body: &'a [u8],
    },
    Open {
        id: [u8; 32],
        epoch: u64,
        peers: &'a [Peer],
        author: Peer,
        context: Context,
        wire: &'a [u8],
    },
    Change {
        id: [u8; 32],
        epoch: u64,
        before: &'a [Peer],
        after: &'a [Peer],
        target: Peer,
        add: Option<&'a [u8]>,
    },
    Join {
        id: [u8; 32],
        epoch: u64,
        peers: &'a [Peer],
        author: Peer,
        wire: &'a [u8],
    },
    ApplyCommit {
        id: [u8; 32],
        epoch: u64,
        before: &'a [Peer],
        after: &'a [Peer],
        author: Peer,
        wire: &'a [u8],
    },
}

pub enum Output {
    Unit,
    KeyPackage(Vec<u8>),
    Ciphertext(Vec<u8>),
    Commit {
        commit: Vec<u8>,
        welcome: Option<Vec<u8>>,
    },
    Plaintext(Zeroizing<Vec<u8>>),
}

/// An exclusive, authenticated OS vault. Bind each authorization to this
/// transaction and invalidate it on failure, revocation or completion.
pub trait Vault {
    /// Authorize this fresh peer only for enrollment at revision zero.
    fn authorize_enrollment(&mut self, peer: Peer) -> Result<()>;

    /// Authenticate the exact operation, directory scope, peer and revision.
    fn authorize(&mut self, peer: Peer, revision: u64, op: &Operation<'_>) -> Result<()>;

    /// Authenticate and unseal only the exact peer and current revision.
    fn read(&mut self, peer: Peer, revision: u64) -> Result<Zeroizing<Vec<u8>>>;

    /// Recheck the bound authorization and durably CAS the protected snapshot
    /// and outbound queue atomically. Revision zero requires a missing device.
    /// Queue only public outbound bytes. Never persist or release plaintext.
    fn commit(
        &mut self,
        peer: Peer,
        expected_revision: u64,
        next_revision: u64,
        snapshot: &[u8],
        output: &Output,
    ) -> Result<()>;
}

fn snapshot(device: &Device) -> Result<Zeroizing<Vec<u8>>> {
    let state = store::snapshot(&device.provider)?;
    let mut bytes = Zeroizing::new(Vec::new());
    bytes
        .try_reserve_exact(state.len().checked_add(32).ok_or(Denied)?)
        .map_err(|_| Denied)?;
    bytes.extend_from_slice(&device.identity);
    bytes.extend_from_slice(&state);
    Ok(bytes)
}

fn restore(local: Peer, bytes: &[u8]) -> Result<Device> {
    let (identity, state) = bytes.split_at_checked(32).ok_or(Denied)?;
    if identity != local.device {
        return Err(Denied);
    }
    let provider = OpenMlsRustCrypto::default();
    store::restore(&provider, state)?;
    let signer = SignatureKeyPair::read(provider.storage(), &local.key, SUITE.signature_algorithm())
        .ok_or(Denied)
        .map_err(|error| {
            Device::clear_provider(&provider);
            error
        })?;
    let device = Device {
        provider,
        signer,
        identity: local.device,
    };
    if device.public_key()? != local.key {
        return Err(Denied);
    }
    Ok(device)
}

pub fn enroll(vault: &mut impl Vault, identity: [u8; 32]) -> Result<Peer> {
    let device = Device::new(identity)?;
    let peer = Peer {
        device: identity,
        key: device.public_key()?,
    };
    if peer.key == [0; 32] {
        return Err(Denied);
    }
    vault.authorize_enrollment(peer)?;
    let state = snapshot(&device)?;
    vault.commit(peer, 0, 1, &state, &Output::Unit)?;
    Ok(peer)
}

pub fn run(
    vault: &mut impl Vault,
    local: Peer,
    revision: u64,
    op: Operation<'_>,
) -> Result<Output> {
    if local.device == [0; 32] || local.key == [0; 32] || revision == 0 {
        return Err(Denied);
    }
    let next_revision = revision.checked_add(1).ok_or(Denied)?;
    vault.authorize(local, revision, &op)?;
    let mut device = restore(local, &vault.read(local, revision)?)?;
    let output = match op {
        Operation::KeyPackage => Output::KeyPackage(device.key_package()?),
        Operation::Create { id } => {
            device.create(id)?;
            Output::Unit
        }
        Operation::Seal {
            id,
            epoch,
            peers,
            context,
            body,
        } => {
            let aad = context.aad(&id, epoch)?;
            Output::Ciphertext(device.seal(id, epoch, peers, &aad, body)?)
        }
        Operation::Open {
            id,
            epoch,
            peers,
            author,
            context,
            wire,
        } => {
            let aad = context.aad(&id, epoch)?;
            Output::Plaintext(device.open(id, epoch, peers, author, &aad, wire)?)
        }
        Operation::Change {
            id,
            epoch,
            before,
            after,
            target,
            add,
        } => {
            let (commit, welcome) = device.change(id, epoch, before, after, target, add)?;
            Output::Commit { commit, welcome }
        }
        Operation::Join {
            id,
            epoch,
            peers,
            author,
            wire,
        } => {
            device.join(id, epoch, peers, author, wire)?;
            Output::Unit
        }
        Operation::ApplyCommit {
            id,
            epoch,
            before,
            after,
            author,
            wire,
        } => {
            device.apply_commit(id, epoch, before, after, author, wire)?;
            Output::Unit
        }
    };
    let state = snapshot(&device)?;
    vault.commit(local, revision, next_revision, &state, &output)?;
    Ok(output)
}
