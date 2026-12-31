//! Native-only boundary. The platform provisions pins before any vault use.
//! No network, untrusted key selection or retention of borrowed plaintext.
#![forbid(unsafe_code)]

use crate::{
    envelope::{
        admit, check, frame, proof, put_object, put_point, put_slot, request, snapshot, Record,
    },
    vault::{Binding, Bytes, Head, Id, Permit},
    Denied, Result,
};
use openmls_rust_crypto::RustCrypto;
use openmls_traits::{
    crypto::OpenMlsCrypto,
    random::OpenMlsRand,
    types::{HashType, SignatureScheme},
};
use zeroize::Zeroizing;

pub type Signature = [u8; 64];

/// The installation commitment, nonexportable key slot and provisioning epoch
/// are stable across process restarts. The two public signing pins are independent.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Slot {
    pub platform: [u8; 2],
    pub installation: Id,
    pub hardware: Id,
    pub epoch: u64,
    pub issuer: Id,
    pub observer: Id,
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Point {
    pub head: Head,
    pub digest: Id,
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Admission {
    pub permit: Permit,
    /// SHA-256 of the exact vault command, pinned before the Rust callback.
    pub command: Id,
    /// SHA-256 of the previous manifest. Zero only on signed genesis.
    pub parent: Id,
}
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Use {
    Mutate = 1,
    Recover = 2,
}

/// Recovery signs a new one-use sequencer authorization over a prior immutable
/// admission. The historical permit is evidence, never refreshed or reused.
#[derive(Clone, Copy)]
pub struct Grant {
    pub admission: Admission,
    pub current: Option<Point>,
    pub counter: u64,
    pub nonce: Id,
    pub issued: u64,
    pub expires: u64,
    /// Immutable committed manifest digest on recovery, zero on mutation.
    pub target: Id,
}

#[derive(Clone, Copy)]
pub struct Pulse {
    pub head: Option<Point>,
    pub counter: u64,
    pub now: u64,
    pub revoked_through: u64,
}

impl Grant {
    /// The issuer authenticates the independently supplied operation, roster,
    /// author generation and policy. Only the public command commitment crosses here.
    pub fn transcript(self, slot: Slot, mode: Use, challenge: Id) -> Bytes {
        let mut b = frame(b"UTMLS-GRANT\0\x01");
        put_slot(&mut b, slot);
        b.push(mode as u8);
        b.extend(challenge);
        admit(&mut b, self.admission);
        put_point(&mut b, self.current);
        b.extend(self.counter.to_be_bytes());
        b.extend(self.nonce);
        b.extend(self.issued.to_be_bytes());
        b.extend(self.expires.to_be_bytes());
        b.extend(self.target);
        b
    }
}

impl Pulse {
    /// The observer independently reads the protected monotonic counter, fences,
    /// exclusive owner, current head and any approved historical index entry.
    pub fn transcript(self, claim: Id, challenge: Id) -> Bytes {
        let mut b = frame(b"UTMLS-LIVE\0\x01");
        b.extend(claim);
        b.extend(challenge);
        put_point(&mut b, self.head);
        b.extend(self.counter.to_be_bytes());
        b.extend(self.now.to_be_bytes());
        b.extend(self.revoked_through.to_be_bytes());
        b
    }
}

/// Signed by the issuer only after the exact head CAS is durable.
pub fn receipt(claim: Id, committed: Point) -> Bytes {
    let mut b = frame(b"UTMLS-COMMIT\0\x01");
    b.extend(claim);
    put_point(&mut b, Some(committed));
    b
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Object {
    pub digest: Id,
    pub size: u32,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    State,
    Outbox,
}

/// The observer builds this independently from durable storage. For a
/// mutation it reads both objects. For a historical delivery the old state
/// reference comes from the authenticated manifest, never restored state.
pub fn readback(claim: Id, challenge: Id, target: Point, state: Object, packet: Object) -> Bytes {
    let mut b = frame(b"UTMLS-READ\0\x01");
    b.extend(claim);
    b.extend(challenge);
    put_point(&mut b, Some(target));
    put_object(&mut b, state);
    put_object(&mut b, packet);
    b
}

#[derive(Clone, Copy)]
pub enum Loss {
    Reservation,
    Quarantine,
}

/// Implementations must exclude competing threads and processes, including
/// during teardown. Recovery requires either verified release or independent
/// reconciliation and exact sequencer permission for this committed output.
pub trait Platform {
    type Lease: Lease;
    fn pins(&self) -> Result<Slot>;
    /// Burn both request IDs, serial and nonce before returning a mutation lease.
    /// For recovery reserve a distinct one-use dispatch against the committed
    /// index without replaying the operation. Reject missing state as genesis
    /// unless this is a newly provisioned slot. Fence partial acquisition on error.
    fn reserve(
        &mut self,
        slot: Slot,
        mode: Use,
        binding: Binding,
        challenge: Id,
    ) -> Result<(Self::Lease, Grant, Signature)>;
}

/// Opaque native guard for one reservation. Every action checks the same
/// live exclusive owner, policy, hardware, epoch, monotonic clock and fences
/// under lock. A crash defaults to quarantine. Never expose a signing oracle.
/// Bound reads before allocation (manifest <= 1024 bytes, object exactly size).
pub trait Lease {
    fn observe(&mut self, challenge: Id) -> Result<(Pulse, Signature)>;
    fn head(&mut self) -> Result<Option<Bytes>>;
    fn history(&mut self, root: Id) -> Result<Bytes>;
    /// Fresh observer signature over readback. Never consult the staging cache.
    fn readback(&mut self, challenge: Id) -> Result<Signature>;
    /// OS AEAD only. Enforce fresh nonces and a nonexportable slot key.
    fn seal(&mut self, kind: Kind, aad: &[u8], plain: &[u8]) -> Result<Bytes>;
    fn open(&mut self, kind: Kind, aad: &[u8], sealed: &[u8], limit: usize) -> Result<Bytes>;
    /// Exclusive create by ciphertext digest. Persist before returning, keep
    /// unpublished objects invisible and never replace an existing object.
    fn stage(&mut self, kind: Kind, object: Object, sealed: &[u8]) -> Result<()>;
    fn fetch(&mut self, kind: Kind, object: Object) -> Result<Bytes>;
    /// Single durable linearization point. Compare exact bytes or true absence,
    /// check both staged objects, signed command, revocation and monotonic pins,
    /// publish the immutable manifest in the operation and outbound index and
    /// advance the hardware head atomically. Keep dispatch fenced through close.
    fn swap(&mut self, expected: Option<&[u8]>, next: &[u8]) -> Result<Signature>;
    /// Recheck live ownership through atomic release. Recover consumes the
    /// exact authorized dispatch irrevocably. No output before release succeeds.
    fn finish(&mut self, mode: Use, current: Point, target: Point) -> Result<()>;
    /// Always invalidate. Burn unused rights, reclaim only provably unpublished
    /// allocations and durably quarantine ambiguous outcomes, including on error
    /// from finish. The native lease destructor must also enforce this contract.
    fn abandon(&mut self, loss: Loss);
}

fn provider() -> &'static RustCrypto {
    static PROVIDER: std::sync::OnceLock<RustCrypto> = std::sync::OnceLock::new();
    PROVIDER.get_or_init(RustCrypto::default)
}

pub(crate) fn digest(data: &[u8]) -> Result<Id> {
    let bytes = Zeroizing::new(
        provider()
            .hash(HashType::Sha2_256, data)
            .map_err(|_| Denied)?,
    );
    bytes.as_slice().try_into().map_err(|_| Denied)
}
fn random(rng: &RustCrypto) -> Result<Id> {
    let n = rng.random_array().map_err(|_| Denied)?;
    check(n != [0; 32])?;
    Ok(n)
}
pub(crate) fn verify(pin: Id, data: &[u8], sig: &[u8]) -> Result<()> {
    check(sig.len() == 64)?;
    provider()
        .verify_signature(SignatureScheme::ED25519, data, &pin, sig)
        .map_err(|_| Denied)
}

pub(crate) struct Guard<L: Lease> {
    native: Option<L>,
    rng: RustCrypto,
    loss: Loss,
    audited: Option<Point>,
    pub slot: Slot,
    pub grant: Grant,
    pub claim: Id,
    pub tip: Option<Point>,
    mode: Use,
    pub now: u64,
    pub floor: u64,
}

impl<L: Lease> Drop for Guard<L> {
    fn drop(&mut self) {
        if let Some(mut n) = self.native.take() {
            n.abandon(self.loss)
        }
    }
}

pub(crate) fn claim<P: Platform>(
    host: &mut P,
    mode: Use,
    want: Binding,
) -> Result<Guard<P::Lease>> {
    request(want)?;
    let slot = host.pins()?;
    check(
        matches!(
            &slot.platform,
            b"IP" | b"PA" | b"AN" | b"TA" | b"MC" | b"WN"
        ) && (1..=i64::MAX as u64).contains(&slot.epoch)
            && [slot.hardware, slot.installation, slot.issuer, slot.observer]
                .iter()
                .all(|v| *v != [0; 32])
            && slot.issuer != slot.observer
            && ![slot.issuer, slot.observer].contains(&want.peer.key),
    )?;
    let rng = RustCrypto::default();
    let nonce = random(&rng)?;
    let (native, grant, sig) = host.reserve(slot, mode, want, nonce)?;
    let mut g = Guard {
        native: Some(native),
        rng,
        loss: Loss::Reservation,
        audited: None,
        slot,
        grant,
        claim: [0; 32],
        tip: grant.current,
        mode,
        now: 0,
        floor: 0,
    };
    let signed = grant.transcript(slot, mode, nonce);
    verify(slot.issuer, &signed, &sig)?;
    g.claim = digest(&signed)?;
    let permit = grant.admission.permit;
    let next = proof(grant.admission)?;
    check(
        permit.binding == want
            && grant.nonce != [0; 32]
            && grant.expires > grant.issued
            && grant.expires - grant.issued <= 30_000,
    )?;
    match mode {
        Use::Mutate => {
            check(
                grant.counter == permit.serial
                    && grant.nonce == permit.nonce
                    && grant.issued == permit.issued
                    && grant.expires == permit.expires
                    && grant.target == [0; 32]
                    && grant.current.map(|p| p.head) == permit.previous
                    && grant.current.map_or([0; 32], |p| p.digest) == grant.admission.parent,
            )?;
        }
        Use::Recover => {
            let tip = grant.current.ok_or(Denied)?;
            snapshot(tip.head)?;
            let a = tip.head.binding.request;
            let b = want.request;
            check(
                grant.nonce != permit.nonce
                    && grant.target != [0; 32]
                    && tip.digest != [0; 32]
                    && grant.counter >= tip.head.serial
                    && tip.head.binding.peer == want.peer
                    && a.directory == b.directory
                    && a.generation == b.generation
                    && a.device_generation == b.device_generation
                    && ((tip.head == next && tip.digest == grant.target)
                        || (tip.head.serial > next.serial
                            && a.revision > next.binding.request.revision
                            && tip.digest != grant.target
                            && ![a.operation, a.outbound].contains(&b.operation)
                            && ![a.operation, a.outbound].contains(&b.outbound))),
            )?;
        }
    }
    g.live()?;
    Ok(g)
}

impl<L: Lease> Guard<L> {
    pub fn native(&mut self) -> Result<&mut L> {
        self.native.as_mut().ok_or(Denied)
    }
    pub fn live(&mut self) -> Result<()> {
        let c = random(&self.rng)?;
        let (s, sig) = self.native()?.observe(c)?;
        verify(self.slot.observer, &s.transcript(self.claim, c), &sig)?;
        check(
            s.head == self.tip
                && s.counter == self.grant.counter
                && s.now >= self.now
                && (self.grant.issued..self.grant.expires).contains(&s.now)
                && s.revoked_through >= self.floor
                && s.revoked_through
                    < self
                        .grant
                        .admission
                        .permit
                        .binding
                        .request
                        .device_generation,
        )?;
        self.now = s.now;
        self.floor = s.revoked_through;
        Ok(())
    }
    pub fn call<T>(&mut self, f: impl FnOnce(&mut L) -> Result<T>) -> Result<T> {
        self.live()?;
        let v = f(self.native()?)?;
        self.live()?;
        Ok(v)
    }
    pub fn fence_loss(&mut self) {
        self.loss = Loss::Quarantine
    }
    pub fn audit(&mut self, target: Point, record: Record) -> Result<()> {
        check(
            self.audited.is_none()
                && self.grant.admission == record.admission
                && proof(record.admission)? == target.head
                && match self.mode {
                    Use::Mutate => Some(target) == self.tip,
                    Use::Recover => target.digest == self.grant.target,
                },
        )?;
        let c = random(&self.rng)?;
        let sig = self.call(|n| n.readback(c))?;
        verify(
            self.slot.observer,
            &readback(self.claim, c, target, record.state, record.packet),
            &sig,
        )?;
        self.audited = Some(target);
        Ok(())
    }
    pub fn finish(mut self) -> Result<()> {
        self.live()?;
        let mode = self.mode;
        let tip = self.tip.ok_or(Denied)?;
        let target = self.audited.ok_or(Denied)?;
        self.fence_loss();
        self.native()?.finish(mode, tip, target)?;
        self.native.take();
        Ok(())
    }
}
