//! Trusted native host entry points. Keep the Os adapter private: only the
//! existing typed vault can drive a mutation or observe decrypted provider data.
#![forbid(unsafe_code)]

use crate::{
    envelope::{authenticate, check, expected_aad, proof, Record, STATE},
    roster::Peer,
    transaction::Operation,
    vault::{self, Binding, Bytes, Delivery, Head, Id, Live, Os, Permit, Request, Stored, Update},
    witness::{claim, digest, receipt, verify, Guard, Kind, Lease, Object, Platform, Point, Use},
    Denied, Result,
};
use zeroize::Zeroizing;

pub use crate::outbox::{recover, Recovered};

pub fn enroll(
    host: &mut impl Platform,
    request: Request,
    device: Id,
    give: impl FnOnce(Peer) -> Result<()>,
) -> Result<()> {
    vault::enroll(&mut Resident::new(host), request, device, give)
}
pub fn run(
    host: &mut impl Platform,
    request: Request,
    local: Peer,
    op: Operation<'_>,
    give: impl FnOnce(Delivery<'_>) -> Result<()>,
) -> Result<()> {
    vault::run(&mut Resident::new(host), request, local, op, give)
}

#[derive(Clone, Copy)]
enum Phase {
    Empty,
    Reserved,
    Authorized,
    Loaded(Record),
    Writable,
    Sealed(Object),
    Checked(Object),
    Committed,
    Confirmed,
    Dead,
}

struct Resident<'a, P: Platform> {
    host: &'a mut P,
    guard: Option<Guard<P::Lease>>,
    phase: Phase,
}

impl<'a, P: Platform> Resident<'a, P> {
    fn new(host: &'a mut P) -> Self {
        Self {
            host,
            guard: None,
            phase: Phase::Empty,
        }
    }
    fn take(&mut self) -> Phase {
        std::mem::replace(&mut self.phase, Phase::Dead)
    }
    fn guard(&mut self, h: &Id) -> Result<&mut Guard<P::Lease>> {
        self.guard.as_mut().filter(|g| g.claim == *h).ok_or(Denied)
    }
}

impl<P: Platform> Os for Resident<'_, P> {
    type Handle = Id;

    fn acquire(&mut self, want: Binding) -> Result<(Id, Permit)> {
        check(matches!(self.take(), Phase::Empty) && self.guard.is_none())?;
        let g = claim(self.host, Use::Mutate, want)?;
        let result = (g.claim, g.grant.admission.permit);
        self.guard = Some(g);
        self.phase = Phase::Reserved;
        Ok(result)
    }
    fn verify(&mut self, h: &Id, p: Permit, frame: &[u8]) -> Result<()> {
        check(matches!(self.take(), Phase::Reserved))?;
        let g = self.guard(h)?;
        check(g.grant.admission.permit == p)?;
        authenticate(g.grant.admission, frame)?;
        g.live()?;
        self.phase = if p.previous.is_none() {
            check(g.read_slot()?.is_none())?;
            Phase::Writable
        } else {
            Phase::Authorized
        };
        Ok(())
    }
    fn live(&mut self, h: &Id) -> Result<Live> {
        let g = self.guard(h)?;
        g.live()?;
        Ok(Live {
            permit: g.grant.admission.permit,
            head: g.tip.map(|p| p.head),
            now: g.now,
            revoked_through: g.floor,
        })
    }
    fn load(&mut self, h: &Id) -> Result<Stored> {
        check(matches!(self.take(), Phase::Authorized))?;
        let g = self.guard(h)?;
        let row = g.read_slot()?.ok_or(Denied)?;
        let head = proof(row.admission)?;
        check(row.admission.permit.nonce != g.grant.admission.permit.nonce)?;
        let sealed = g.fetch(Kind::State, row.state)?;
        self.phase = Phase::Loaded(row);
        Ok(Stored { head, sealed })
    }
    fn seal(&mut self, h: &Id, aad: &[u8], plain: &[u8]) -> Result<Bytes> {
        check(matches!(self.take(), Phase::Writable))?;
        let g = self.guard(h)?;
        let next = proof(g.grant.admission)?;
        check(
            expected_aad(next).as_slice() == aad && plain.starts_with(&next.binding.peer.device),
        )?;
        let sealed = g.seal_state(plain)?;
        self.phase = Phase::Sealed(Object::identify(&sealed, STATE)?);
        Ok(sealed)
    }
    fn open(&mut self, h: &Id, aad: &[u8], sealed: &[u8]) -> Result<Bytes> {
        let phase = self.take();
        let g = self.guard(h)?;
        let (admission, object, done) = match phase {
            Phase::Loaded(row) => (row.admission, row.state, Phase::Writable),
            Phase::Sealed(o) => (g.grant.admission, o, Phase::Checked(o)),
            _ => return Err(Denied),
        };
        let head = proof(admission)?;
        check(expected_aad(head).as_slice() == aad)?;
        let plain = g.open_state(admission, object, sealed)?;
        check(plain.starts_with(&head.binding.peer.device))?;
        self.phase = done;
        Ok(plain)
    }
    fn cas(&mut self, h: &Id, old: Option<Head>, next: &Update) -> Result<Bytes> {
        let Phase::Checked(state) = self.take() else {
            return Err(Denied);
        };
        let g = self.guard(h)?;
        let head = proof(g.grant.admission)?;
        check(
            old == g.grant.admission.permit.previous
                && head == next.state.head
                && state == Object::identify(&next.state.sealed, STATE)?,
        )?;
        let record = g.stage_packet(state, &next.packet)?;
        g.call(|n| n.stage(Kind::State, state, &next.state.sealed))?;
        let bytes = record.encode(g.slot)?;
        let point = Point {
            head,
            digest: digest(&bytes)?,
        };
        check(point.digest != g.grant.admission.parent)?;
        let prior = g.read_slot()?.map(|v| v.encode(g.slot)).transpose()?;
        // No second swap, including after a lost receipt or failed witness read.
        g.live()?;
        g.fence_loss();
        let sig = g
            .native()?
            .swap(prior.as_ref().map(|v| v.as_slice()), &bytes)?;
        g.tip = Some(point);
        verify(g.slot.issuer, &receipt(g.claim, point), &sig)?;
        g.live()?;
        self.phase = Phase::Committed;
        Ok(Zeroizing::new(sig.to_vec()))
    }
    fn confirm(&mut self, h: &Id, sig: &[u8]) -> Result<Update> {
        check(matches!(self.take(), Phase::Committed))?;
        let g = self.guard(h)?;
        let point = g.tip.ok_or(Denied)?;
        verify(g.slot.issuer, &receipt(g.claim, point), sig)?;
        // Read both indexes and both objects under fresh independent observations.
        // No candidate bytes or packet buffers survive from cas.
        let slot = g.read_slot()?.ok_or(Denied)?;
        let row = g.record(point)?;
        check(
            slot.admission == row.admission && slot.state == row.state && slot.packet == row.packet,
        )?;
        let sealed = g.fetch(Kind::State, row.state)?;
        let packet = g.packet(row)?;
        g.audit(point, row)?;
        g.read_slot()?.ok_or(Denied)?;
        self.phase = Phase::Confirmed;
        Ok(Update {
            state: Stored {
                head: point.head,
                sealed,
            },
            packet,
        })
    }
    fn release(&mut self, h: Id, verified: bool) -> Result<()> {
        let g = self.guard.take().ok_or(Denied)?;
        check(matches!(self.take(), Phase::Confirmed) && verified && g.claim == h)?;
        g.finish()
    }
}
