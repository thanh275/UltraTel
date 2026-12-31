//! Operate only on a fresh or sealed single-owner provider in an exclusive transaction.
//! Commit state durably before releasing any public output. Discard the instance
//! whenever authorization or mutation fails.

mod change;
mod data;
mod envelope;
mod outbox;
mod receive;
pub mod resident;
pub mod roster;
mod store;
pub mod transaction;
pub mod vault;
pub mod witness;

use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
use openmls_traits::OpenMlsProvider;
use tls_codec::Serialize as _;
use zeroize::Zeroize;

pub const SUITE: Ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;

#[derive(Debug, Copy, Clone)]
pub struct Denied;

pub type Result<T> = std::result::Result<T, Denied>;

struct Device {
    provider: OpenMlsRustCrypto,
    signer: SignatureKeyPair,
    identity: [u8; 32],
}

impl Device {
    /// Use an opaque device and generation reference assigned by the authenticated
    /// directory. Never supply personal data.
    pub fn new(identity: [u8; 32]) -> Result<Self> {
        if identity == [0; 32] {
            return Err(Denied);
        }
        let provider = OpenMlsRustCrypto::default();
        let signer = SignatureKeyPair::new(SUITE.signature_algorithm()).map_err(|_| Denied)?;
        signer.store(provider.storage()).map_err(|_| Denied)?;
        Ok(Self {
            provider,
            signer,
            identity,
        })
    }

    pub fn public_key(&self) -> Result<[u8; 32]> {
        self.signer.public().try_into().map_err(|_| Denied)
    }

    fn credential(&self) -> CredentialWithKey {
        CredentialWithKey {
            credential: BasicCredential::new(self.identity.to_vec()).into(),
            signature_key: self.signer.public().into(),
        }
    }

    /// Return only the public TLS-encoded key package for single-use distribution.
    pub fn key_package(&mut self) -> Result<Vec<u8>> {
        let bundle = KeyPackage::builder()
            .build(SUITE, &self.provider, &self.signer, self.credential())
            .map_err(|_| Denied)?;
        bundle
            .key_package()
            .tls_serialize_detached()
            .map_err(|_| Denied)
    }

    /// Supply an independently assigned, fresh random group identifier.
    pub fn create(&mut self, id: [u8; 32]) -> Result<()> {
        if id == [0; 32] {
            return Err(Denied);
        }
        let gid = GroupId::from_slice(&id);
        if MlsGroup::load(self.provider.storage(), &gid)
            .map_err(|_| Denied)?
            .is_some()
        {
            return Err(Denied);
        }
        let config = MlsGroupCreateConfig::builder()
            .ciphersuite(SUITE)
            .wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
            .max_past_epochs(0)
            .use_ratchet_tree_extension(true)
            .build();
        let group = MlsGroup::new_with_group_id(
            &self.provider,
            &self.signer,
            &config,
            GroupId::from_slice(&id),
            self.credential(),
        )
        .map_err(|_| Denied)?;
        if !group.is_active()
            || group.group_id() != &gid
            || group.epoch().as_u64() != 0
            || group.ciphersuite() != SUITE
        {
            return Err(Denied);
        }
        let mut members = group.members();
        let member = members.next().ok_or(Denied)?;
        if members.next().is_some()
            || member.index != group.own_leaf_index()
            || member.credential != self.credential().credential
            || member.signature_key.as_slice() != self.signer.public()
        {
            return Err(Denied);
        }
        Ok(())
    }
}

impl Drop for Device {
    fn drop(&mut self) {
        Self::clear_provider(&self.provider);
    }
}

impl Device {
    fn clear_provider(provider: &OpenMlsRustCrypto) {
        let mut values = match provider.storage().values.write() {
            Ok(values) => values,
            Err(poisoned) => poisoned.into_inner(),
        };
        for (mut key, mut value) in values.drain() {
            key.zeroize();
            value.zeroize();
        }
    }
}
