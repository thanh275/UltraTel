//! Canonical, fixed-width manifests. All integers are unsigned big endian.
#![forbid(unsafe_code)]
use crate::{
    roster::Peer,
    vault::{Action, Binding, Bytes, Head, Permit, Request},
    witness::{digest, Admission, Object, Point, Slot},
    Denied, Result,
};
use zeroize::Zeroizing;

pub(crate) const MIB: usize = 1 << 20;
pub(crate) const STATE: usize = 16 * MIB + 32;
pub(crate) const PACKET: usize = 16 * MIB + 16;
const LIMIT: usize = 1024;
const HEADER: &[u8] = b"UTMLS-ROOT\0\x01";

pub(crate) fn check(ok: bool) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(Denied)
    }
}
pub(crate) fn frame(tag: &[u8]) -> Bytes {
    let mut b = Zeroizing::new(Vec::with_capacity(LIMIT + 64));
    b.extend_from_slice(tag);
    b
}
pub(crate) fn put_slot(b: &mut Vec<u8>, s: Slot) {
    b.extend(s.platform);
    b.extend(s.installation);
    b.extend(s.hardware);
    b.extend(s.epoch.to_be_bytes());
    b.extend(s.issuer);
    b.extend(s.observer);
}
fn binding(b: &mut Vec<u8>, v: Binding) {
    let r = v.request;
    b.push(v.action as u8);
    b.extend(r.directory);
    b.extend(r.generation.to_be_bytes());
    b.extend(r.device_generation.to_be_bytes());
    b.extend(v.peer.device);
    b.extend(v.peer.key);
    b.extend(r.revision.to_be_bytes());
    b.extend(r.operation);
    b.extend(r.outbound);
}
fn put_head(b: &mut Vec<u8>, h: Head) {
    binding(b, h.binding);
    b.extend(h.serial.to_be_bytes());
}
pub(crate) fn put_point(b: &mut Vec<u8>, p: Option<Point>) {
    b.push(u8::from(p.is_some()));
    if let Some(p) = p {
        put_head(b, p.head);
        b.extend(p.digest);
    }
}
pub(crate) fn admit(b: &mut Vec<u8>, a: Admission) {
    let p = a.permit;
    binding(b, p.binding);
    b.push(u8::from(p.previous.is_some()));
    if let Some(old) = p.previous {
        put_head(b, old)
    }
    b.extend(p.nonce);
    b.extend(p.authenticator);
    b.extend(p.serial.to_be_bytes());
    b.extend(p.issued.to_be_bytes());
    b.extend(p.expires.to_be_bytes());
    b.extend(a.command);
    b.extend(a.parent);
}

pub(crate) fn request(b: Binding) -> Result<()> {
    let r = b.request;
    check(
        r.revision < u64::MAX
            && (b.action == Action::Enroll) == (r.revision == 0)
            && r.generation > 0
            && r.device_generation > 0
            && r.operation != r.outbound
            && [
                r.operation,
                r.outbound,
                r.directory,
                b.peer.device,
                b.peer.key,
            ]
            .iter()
            .all(|id| *id != [0; 32]),
    )
}

pub(crate) fn snapshot(h: Head) -> Result<()> {
    check(h.binding.request.revision <= h.serial)?;
    let mut b = h.binding;
    b.request.revision = b.request.revision.checked_sub(1).ok_or(Denied)?;
    request(b)
}

pub(crate) fn proof(a: Admission) -> Result<Head> {
    let p = a.permit;
    let b = p.binding;
    let r = b.request;
    let mut h = Head {
        binding: b,
        serial: p.serial,
    };
    h.binding.request.revision = r.revision.checked_add(1).ok_or(Denied)?;
    snapshot(h)?;
    check(
        p.nonce != [0; 32]
            && p.authenticator != [0; 32]
            && a.command != [0; 32]
            && p.expires > p.issued
            && p.expires - p.issued <= 30_000,
    )?;
    if let Some(old) = p.previous {
        snapshot(old)?;
        let o = old.binding.request;
        check(
            a.parent != [0; 32]
                && old.serial < p.serial
                && old.binding.peer == b.peer
                && o.revision == r.revision
                && o.directory == r.directory
                && o.generation == r.generation
                && o.device_generation == r.device_generation
                && ![o.operation, o.outbound].contains(&r.operation)
                && ![o.operation, o.outbound].contains(&r.outbound),
        )?;
    } else {
        check(r.revision == 0 && a.parent == [0; 32])?
    }
    Ok(h)
}

/// Only vault::run builds these bytes. Reuse its exact typed encoding rather
/// than parsing body data a second time or signing a caller's chosen digest.
pub(crate) fn authenticate(a: Admission, raw: &[u8]) -> Result<()> {
    let mut b = frame(b"UTMLS-OPERATION\0\x01");
    binding(&mut b, a.permit.binding);
    check(raw.len() <= 9 * MIB && raw.starts_with(&b))?;
    let tail = &raw[b.len()..];
    match a.permit.binding.action {
        Action::Enroll | Action::Package => check(tail.is_empty())?,
        Action::Create => check(tail.len() == 40 && tail[..32] != [0; 32] && tail[32..] == [0; 8])?,
        _ => check(tail.len() > 40 && tail[..32] != [0; 32])?,
    }
    check(digest(raw)? == a.command)
}

pub(crate) fn expected_aad(h: Head) -> Bytes {
    let mut b = frame(b"UTMLS-SNAPSHOT\0\x01");
    put_head(&mut b, h);
    b
}

pub(crate) fn aad(slot: Slot, a: Admission, state: Option<Object>) -> Bytes {
    let mut b = frame(b"UTMLS-SEALED\0\x01");
    put_slot(&mut b, slot);
    admit(&mut b, a);
    b.push(u8::from(state.is_some()));
    if let Some(object) = state {
        put_object(&mut b, object)
    }
    b
}

pub(crate) fn put_object(b: &mut Vec<u8>, o: Object) {
    b.extend(o.digest);
    b.extend(o.size.to_be_bytes());
}

impl Object {
    pub(crate) fn identify(bytes: &[u8], max: usize) -> Result<Self> {
        check((17..=max + 4096).contains(&bytes.len()))?;
        let id = Self {
            digest: digest(bytes)?,
            size: u32::try_from(bytes.len()).map_err(|_| Denied)?,
        };
        id.bound(max)?;
        Ok(id)
    }
    fn bound(self, max: usize) -> Result<()> {
        check(
            self.digest != [0; 32]
                && (17..=max + 4096).contains(&(self.size as usize))
                && max + 4096 <= 32 * MIB,
        )
    }
}

pub(crate) struct Reader<'a>(pub &'a [u8]);
impl<'a> Reader<'a> {
    pub fn take(&mut self, len: usize) -> Result<&'a [u8]> {
        let (field, rest) = self.0.split_at_checked(len).ok_or(Denied)?;
        self.0 = rest;
        Ok(field)
    }
    fn fixed<const N: usize>(&mut self) -> Result<[u8; N]> {
        self.take(N)?.try_into().map_err(|_| Denied)
    }
    pub fn byte(&mut self) -> Result<u8> {
        Ok(self.fixed::<1>()?[0])
    }
    pub fn number(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.fixed()?))
    }
    fn long(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.fixed()?))
    }
    fn binding(&mut self) -> Result<Binding> {
        let action = match self.byte()? {
            1 => Action::Enroll,
            2 => Action::Package,
            3 => Action::Create,
            4 => Action::Seal,
            5 => Action::Open,
            6 => Action::Add,
            7 => Action::Remove,
            8 => Action::Join,
            9 => Action::Apply,
            _ => return Err(Denied),
        };
        let directory = self.fixed()?;
        let generation = self.long()?;
        let device_generation = self.long()?;
        let peer = Peer {
            device: self.fixed()?,
            key: self.fixed()?,
        };
        let request = Request {
            directory,
            generation,
            device_generation,
            revision: self.long()?,
            operation: self.fixed()?,
            outbound: self.fixed()?,
        };
        Ok(Binding {
            request,
            peer,
            action,
        })
    }
    fn object(&mut self) -> Result<Object> {
        Ok(Object {
            digest: self.fixed()?,
            size: self.number()?,
        })
    }
    fn admission(&mut self) -> Result<Admission> {
        let binding = self.binding()?;
        let previous = match self.byte()? {
            0 => None,
            1 => Some(Head {
                binding: self.binding()?,
                serial: self.long()?,
            }),
            _ => return Err(Denied),
        };
        let permit = Permit {
            binding,
            previous,
            nonce: self.fixed()?,
            authenticator: self.fixed()?,
            serial: self.long()?,
            issued: self.long()?,
            expires: self.long()?,
        };
        Ok(Admission {
            permit,
            command: self.fixed()?,
            parent: self.fixed()?,
        })
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Record {
    pub admission: Admission,
    pub state: Object,
    pub packet: Object,
}

impl Record {
    pub fn encode(self, slot: Slot) -> Result<Bytes> {
        proof(self.admission)?;
        self.state.bound(STATE)?;
        self.packet.bound(PACKET)?;
        check(self.state.size >= 60 && self.state.digest != self.packet.digest)?;
        let mut b = frame(HEADER);
        put_slot(&mut b, slot);
        admit(&mut b, self.admission);
        put_object(&mut b, self.state);
        put_object(&mut b, self.packet);
        check(b.len() <= LIMIT)?;
        Ok(b)
    }
    pub fn decode(slot: Slot, bytes: &[u8], expected: Point) -> Result<Self> {
        check(bytes.len() <= LIMIT && digest(bytes)? == expected.digest)?;
        let mut prefix = frame(HEADER);
        put_slot(&mut prefix, slot);
        let mut r = Reader(bytes.strip_prefix(prefix.as_slice()).ok_or(Denied)?);
        let rec = Self {
            admission: r.admission()?,
            state: r.object()?,
            packet: r.object()?,
        };
        check(
            r.0.is_empty()
                && proof(rec.admission)? == expected.head
                && rec.encode(slot)?.as_slice() == bytes,
        )?;
        Ok(rec)
    }
}
