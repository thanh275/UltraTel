//! Authenticated immutable objects. Recovery never opens MLS state.
#![forbid(unsafe_code)]

use crate::{
    envelope::{aad, check, proof, Reader, Record, MIB, PACKET, STATE},
    vault::{Action, Binding, Bytes, Head, Packet},
    witness::{claim, Guard, Kind, Lease, Object, Platform, Point, Use},
    Denied, Result,
};
use zeroize::Zeroizing;

const HEADER: &[u8] = b"UTQ\x01";

fn field(data: &[u8], max: usize) -> Result<&[u8]> {
    check((1..=max).contains(&data.len()))?;
    Ok(data)
}

fn encode(action: Action, packet: &Packet) -> Result<Bytes> {
    let parts: [Option<&[u8]>; 2] = match (action, packet) {
        (
            Action::Enroll | Action::Open | Action::Join | Action::Create | Action::Apply,
            Packet::Ack,
        ) => [None, None],
        (Action::Package, Packet::Package(data)) => [Some(field(data, 65536)?), None],
        (Action::Seal, Packet::Ciphertext(data)) => [Some(field(data, 2 * MIB)?), None],
        (Action::Add | Action::Remove, Packet::Change { commit, welcome }) => {
            check(welcome.is_some() == (action == Action::Add))?;
            [
                Some(field(commit, 8 * MIB)?),
                welcome.as_deref().map(|v| field(v, 8 * MIB)).transpose()?,
            ]
        }
        _ => return Err(Denied),
    };
    let mut bytes = Zeroizing::new(Vec::new());
    let length = parts
        .iter()
        .flatten()
        .map(|part| 4 + part.len())
        .sum::<usize>()
        + HEADER.len()
        + 1;
    check(length <= PACKET)?;
    bytes.try_reserve_exact(length).map_err(|_| Denied)?;
    bytes.extend_from_slice(HEADER);
    bytes.push(action as u8);
    for part in parts.into_iter().flatten() {
        bytes.extend((part.len() as u32).to_be_bytes());
        bytes.extend_from_slice(part);
    }
    Ok(bytes)
}

fn decode(action: Action, bytes: &[u8]) -> Result<Packet> {
    let mut r = Reader(bytes.strip_prefix(HEADER).ok_or(Denied)?);
    check(r.byte()? == action as u8)?;
    let mut part = |max| {
        let len = r.number()? as usize;
        check((1..=max).contains(&len))?;
        let data = r.take(len)?;
        let mut out = Vec::new();
        out.try_reserve_exact(len).map_err(|_| Denied)?;
        out.extend_from_slice(data);
        Ok(out)
    };
    let result = match action {
        Action::Package => Packet::Package(part(65536)?),
        Action::Seal => Packet::Ciphertext(part(2 * MIB)?),
        Action::Add | Action::Remove => Packet::Change {
            commit: part(8 * MIB)?,
            welcome: if action == Action::Add {
                Some(part(8 * MIB)?)
            } else {
                None
            },
        },
        Action::Enroll | Action::Open | Action::Join | Action::Create | Action::Apply => {
            Packet::Ack
        }
    };
    check(r.0.is_empty())?;
    Ok(result)
}

fn protected(plain: &[u8], cipher: &[u8]) -> Result<()> {
    check(
        (plain.len() + 16..=plain.len() + 4096).contains(&cipher.len())
            && !cipher.starts_with(plain)
            && !cipher.ends_with(plain),
    )
}

impl<L: Lease> Guard<L> {
    pub fn read_slot(&mut self) -> Result<Option<Record>> {
        let raw = self.call(|n| n.head())?;
        match (self.tip, raw) {
            (None, None) => Ok(None),
            (Some(point), Some(bytes)) => Record::decode(self.slot, &bytes, point).map(Some),
            _ => Err(Denied),
        }
    }
    pub fn record(&mut self, p: Point) -> Result<Record> {
        let raw = self.call(|n| n.history(p.digest))?;
        let rec = Record::decode(self.slot, &raw, p)?;
        check(rec.admission == self.grant.admission)?;
        Ok(rec)
    }
    pub fn fetch(&mut self, kind: Kind, object: Object) -> Result<Bytes> {
        let bytes = self.call(|n| n.fetch(kind, object))?;
        let limit = if kind == Kind::State { STATE } else { PACKET };
        check(Object::identify(&bytes, limit)? == object)?;
        Ok(bytes)
    }
    pub fn seal_state(&mut self, plain: &[u8]) -> Result<Bytes> {
        check((44..=STATE).contains(&plain.len()))?;
        let scope = aad(self.slot, self.grant.admission, None);
        let cipher = self.call(|n| n.seal(Kind::State, &scope, plain))?;
        protected(plain, &cipher)?;
        Ok(cipher)
    }
    pub fn open_state(
        &mut self,
        record: crate::witness::Admission,
        object: Object,
        cipher: &[u8],
    ) -> Result<Bytes> {
        check(Object::identify(cipher, STATE)? == object)?;
        let scope = aad(self.slot, record, None);
        let plain = self.call(|n| n.open(Kind::State, &scope, cipher, STATE))?;
        check((44..=STATE).contains(&plain.len()))?;
        protected(&plain, cipher)?;
        Ok(plain)
    }
    pub fn stage_packet(&mut self, state: Object, packet: &Packet) -> Result<Record> {
        let a = self.grant.admission;
        let bytes = encode(a.permit.binding.action, packet)?;
        let scope = aad(self.slot, a, Some(state));
        let cipher = self.call(|n| n.seal(Kind::Outbox, &scope, &bytes))?;
        protected(&bytes, &cipher)?;
        let object = Object::identify(&cipher, PACKET)?;
        check(object.digest != state.digest)?;
        let back = self.call(|n| n.open(Kind::Outbox, &scope, &cipher, PACKET))?;
        check(*back == *bytes)?;
        drop((back, bytes));
        self.call(|n| n.stage(Kind::Outbox, object, &cipher))?;
        Ok(Record {
            admission: a,
            state,
            packet: object,
        })
    }
    pub fn packet(&mut self, rec: Record) -> Result<Packet> {
        let cipher = self.fetch(Kind::Outbox, rec.packet)?;
        let scope = aad(self.slot, rec.admission, Some(rec.state));
        let plain = self.call(|n| n.open(Kind::Outbox, &scope, &cipher, PACKET))?;
        check((5..=PACKET).contains(&plain.len()))?;
        protected(&plain, &cipher)?;
        decode(rec.admission.permit.binding.action, &plain)
    }
}

/// The authenticated sequencer consumes the dispatch right under the protected
/// lock. A caller losing this result must reconcile, never rerun or resend.
pub struct Recovered {
    head: Head,
    packet: Packet,
}
impl Recovered {
    pub fn head(&self) -> Head {
        self.head
    }
    pub fn packet(&self) -> &Packet {
        &self.packet
    }
}

pub fn recover(host: &mut impl Platform, want: Binding) -> Result<Recovered> {
    let mut g = claim(host, Use::Recover, want)?;
    g.fence_loss();
    let current = g.read_slot()?.ok_or(Denied)?;
    let head = proof(g.grant.admission)?;
    let target = Point {
        head,
        digest: g.grant.target,
    };
    let rec = g.record(target)?;
    if target == g.tip.ok_or(Denied)? {
        check(
            current.admission == rec.admission
                && current.state == rec.state
                && current.packet == rec.packet,
        )?;
    }
    if current.admission.permit.binding.request.revision == head.binding.request.revision {
        check(
            current.admission.permit.previous == Some(head)
                && current.admission.parent == target.digest,
        )?;
    }
    let packet = g.packet(rec)?;
    g.audit(target, rec)?;
    g.read_slot()?.ok_or(Denied)?;
    g.finish()?;
    Ok(Recovered { head, packet })
}
