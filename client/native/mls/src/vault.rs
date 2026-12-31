//! Only the durable outbox sends. Errors may follow a durable change.
//! Reconcile by ID. Never retry.
#![forbid(unsafe_code)]

use crate::{
    roster::{check_peers, Peer},
    transaction::{self, Operation, Output, Vault},
    Denied, Result,
};
use zeroize::Zeroizing;

pub type Id = [u8; 32];
pub type Bytes = Zeroizing<Vec<u8>>;
const MIB: usize = 1 << 20;
const MAX: usize = 16 * MIB + 32;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Request {
    pub directory: Id,
    pub generation: u64,
    pub device_generation: u64,
    pub revision: u64,
    pub operation: Id,
    pub outbound: Id,
}

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Action {
    Enroll = 1,
    Package = 2,
    Create = 3,
    Seal = 4,
    Open = 5,
    Add = 6,
    Remove = 7,
    Join = 8,
    Apply = 9,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Binding {
    pub request: Request,
    pub peer: Peer,
    pub action: Action,
}

/// Binding includes the committed revision.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Head {
    pub binding: Binding,
    pub serial: u64,
}

/// Signed permit for the entire command. Times are monotonic milliseconds.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Permit {
    pub binding: Binding,
    pub previous: Option<Head>,
    pub nonce: Id,
    pub authenticator: Id,
    pub serial: u64,
    pub issued: u64,
    pub expires: u64,
}

pub struct Live {
    pub permit: Permit,
    pub head: Option<Head>,
    pub now: u64,
    pub revoked_through: u64,
}

#[derive(PartialEq, Eq)]
pub struct Stored {
    pub head: Head,
    pub sealed: Bytes,
}

/// Open, Join and Apply can record only acknowledgements.
#[derive(PartialEq, Eq)]
pub enum Packet {
    Ack,
    Package(Vec<u8>),
    Ciphertext(Vec<u8>),
    Change {
        commit: Vec<u8>,
        welcome: Option<Vec<u8>>,
    },
}

#[derive(PartialEq, Eq)]
pub struct Update {
    pub state: Stored,
    pub packet: Packet,
}

/// Trusted local hardware with independent directory and command pins.
/// No fallback, network, panics or retention of unsealed inputs.
pub trait Os {
    type Handle;

    /// Exclusive across processes. Burn both IDs, nonce and serial on
    /// acquisition. Enroll only a fresh peer on a new provisioned slot.
    /// Reject reentry. Release partial acquisitions on error.
    fn acquire(&mut self, want: Binding) -> Result<(Self::Handle, Permit)>;
    /// Authenticate the exact canonical bytes against the pinned permit.
    /// For Open verify the author's signed generation in this directory.
    fn verify(&mut self, h: &Self::Handle, permit: Permit, frame: &[u8]) -> Result<()>;
    /// Fence revocation through release. Reject stale state or lost
    /// locks. Persist revoked generations across reinstalls.
    fn live(&mut self, h: &Self::Handle) -> Result<Live>;
    fn load(&mut self, h: &Self::Handle) -> Result<Stored>;
    /// OS AEAD, fresh nonces, exact AAD, nonexportable key.
    /// Bound buffer sizes before allocation.
    fn seal(&mut self, h: &Self::Handle, aad: &[u8], plain: &[u8]) -> Result<Bytes>;
    fn open(&mut self, h: &Self::Handle, aad: &[u8], sealed: &[u8]) -> Result<Bytes>;
    /// Revalidate inside one rollback-resistant durable CAS. None requires
    /// true absence. Atomically write snapshot and unique immutable packet
    /// or ack. No dispatch before verified release and sequencer permission.
    fn cas(&mut self, h: &Self::Handle, old: Option<Head>, next: &Update) -> Result<Bytes>;
    /// Authenticate the receipt for this lease and independently read back
    /// both durable rows. Never echo staged buffers.
    fn confirm(&mut self, h: &Self::Handle, receipt: &[u8]) -> Result<Update>;
    /// Invalidate even on error. Keep ambiguous or unverified writes fenced.
    fn release(&mut self, h: Self::Handle, verified: bool) -> Result<()>;
}

fn require(ok: bool) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(Denied)
    }
}

fn peer(v: &mut Vec<u8>, p: Peer) {
    v.extend(p.device);
    v.extend(p.key);
}

impl Binding {
    fn frame(self, domain: &[u8]) -> Bytes {
        let r = self.request;
        let mut v = Zeroizing::new(Vec::with_capacity(320));
        v.extend_from_slice(domain);
        v.push(self.action as u8);
        v.extend(r.directory);
        v.extend(r.generation.to_be_bytes());
        v.extend(r.device_generation.to_be_bytes());
        peer(&mut v, self.peer);
        v.extend(r.revision.to_be_bytes());
        v.extend(r.operation);
        v.extend(r.outbound);
        v
    }

    fn valid(self) -> Result<()> {
        let r = self.request;
        require(
            [
                r.directory,
                r.operation,
                r.outbound,
                self.peer.device,
                self.peer.key,
            ]
            .iter()
            .all(|x| *x != [0; 32])
                && r.operation != r.outbound
                && r.generation > 0
                && r.device_generation > 0
                && (self.action == Action::Enroll) == (r.revision == 0)
                && r.revision < u64::MAX,
        )
    }
}

impl Head {
    fn aad(self) -> Bytes {
        let mut v = self.binding.frame(b"UTMLS-SNAPSHOT\0\x01");
        v.extend(self.serial.to_be_bytes());
        v
    }
}

impl Permit {
    fn next(self) -> Result<Head> {
        let mut binding = self.binding;
        let r = &mut binding.request;
        r.revision = r.revision.checked_add(1).ok_or(Denied)?;
        Ok(Head {
            binding,
            serial: self.serial,
        })
    }

    fn validate(self, want: Binding) -> Result<()> {
        require(
            self.binding == want
                && self.nonce != [0; 32]
                && self.authenticator != [0; 32]
                && self.serial > 0
                && self.expires > self.issued
                && self.expires - self.issued <= 30_000,
        )?;
        let r = want.request;
        let Some(old) = self.previous else {
            return require(r.revision == 0);
        };
        let p = old.binding.request;
        require(
            r.revision > 0
                && old.serial > 0
                && old.serial < self.serial
                && p.revision == r.revision
                && old.binding.peer == want.peer
                && p.directory == r.directory
                && p.generation == r.generation
                && p.device_generation == r.device_generation
                && p.operation != [0; 32]
                && p.outbound != [0; 32]
                && p.operation != p.outbound
                && p.operation != r.operation
                && p.outbound != r.outbound
                && (old.binding.action == Action::Enroll) == (p.revision == 1),
        )
    }
}

fn roster(v: &mut Vec<u8>, list: &[Peer], local: Peer) -> Result<()> {
    check_peers(list, local)?;
    v.extend((list.len() as u32).to_be_bytes());
    v.try_reserve_exact(list.len() * 64).map_err(|_| Denied)?;
    for p in list {
        peer(v, *p);
    }
    Ok(())
}

// Append the body last, after reserving, to avoid unzeroized reallocations.
fn payload(v: &mut Vec<u8>, bytes: &[u8], max: usize) -> Result<()> {
    require((1..=max).contains(&bytes.len()))?;
    v.extend((bytes.len() as u32).to_be_bytes());
    v.try_reserve_exact(bytes.len()).map_err(|_| Denied)?;
    v.extend_from_slice(bytes);
    Ok(())
}

fn action(op: &Operation<'_>) -> Action {
    match op {
        Operation::KeyPackage => Action::Package,
        Operation::Create { .. } => Action::Create,
        Operation::Seal { .. } => Action::Seal,
        Operation::Open { .. } => Action::Open,
        Operation::Change { add: Some(_), .. } => Action::Add,
        Operation::Change { add: None, .. } => Action::Remove,
        Operation::Join { .. } => Action::Join,
        Operation::ApplyCommit { .. } => Action::Apply,
    }
}

fn command(b: Binding, op: Option<&Operation<'_>>) -> Result<Bytes> {
    let mut v = b.frame(b"UTMLS-OPERATION\0\x01");
    let Some(op) = op else { return Ok(v) };
    let local = b.peer;
    let (id, epoch) = match op {
        Operation::KeyPackage => return Ok(v),
        Operation::Create { id } => (id, 0),
        Operation::Seal { id, epoch, .. }
        | Operation::Open { id, epoch, .. }
        | Operation::Change { id, epoch, .. }
        | Operation::Join { id, epoch, .. }
        | Operation::ApplyCommit { id, epoch, .. } => (id, *epoch),
    };
    require(*id != [0; 32])?;
    v.extend(id);
    v.extend(epoch.to_be_bytes());
    match op {
        Operation::Seal {
            peers, context: c, ..
        }
        | Operation::Open {
            peers, context: c, ..
        } => {
            roster(&mut v, peers, local)?;
            require(c.generation > 0 && c.reference != [0; 32] && c.index < c.count)?;
            v.push(c.purpose as u8);
            v.extend(c.generation.to_be_bytes());
            v.extend(c.reference);
            v.extend(c.index.to_be_bytes());
            v.extend(c.count.to_be_bytes());
        }
        Operation::Change { before, after, .. } | Operation::ApplyCommit { before, after, .. } => {
            roster(&mut v, before, local)?;
            roster(&mut v, after, local)?;
        }
        Operation::Join { peers, .. } => roster(&mut v, peers, local)?,
        _ => {}
    }
    match op {
        Operation::Seal { body, context, .. } => {
            require(context.generation == b.request.generation)?;
            payload(&mut v, body, MIB)?;
        }
        Operation::Change { target, add, .. } => {
            peer(&mut v, *target);
            if let Some(kp) = add {
                payload(&mut v, kp, 64 * 1024)?;
            }
        }
        Operation::Open { author, wire, .. }
        | Operation::Join { author, wire, .. }
        | Operation::ApplyCommit { author, wire, .. } => {
            peer(&mut v, *author);
            payload(
                &mut v,
                wire,
                if b.action == Action::Open {
                    2 * MIB
                } else {
                    8 * MIB
                },
            )?;
        }
        _ => {}
    }
    Ok(v)
}

fn copy(bytes: &[u8], max: usize) -> Result<Vec<u8>> {
    require((1..=max).contains(&bytes.len()))?;
    let mut v = Vec::new();
    v.try_reserve_exact(bytes.len()).map_err(|_| Denied)?;
    v.extend_from_slice(bytes);
    Ok(v)
}

fn publication(a: Action, out: &Output) -> Result<Packet> {
    match (a, out) {
        (Action::Enroll | Action::Create | Action::Join | Action::Apply, Output::Unit) => {
            Ok(Packet::Ack)
        }
        (Action::Open, Output::Plaintext(m)) if (1..=MIB).contains(&m.len()) => Ok(Packet::Ack),
        (Action::Package, Output::KeyPackage(k)) => Ok(Packet::Package(copy(k, 65536)?)),
        (Action::Seal, Output::Ciphertext(c)) => Ok(Packet::Ciphertext(copy(c, 2 * MIB)?)),
        (Action::Add | Action::Remove, Output::Commit { commit, welcome }) => {
            require(welcome.is_some() == (a == Action::Add))?;
            Ok(Packet::Change {
                commit: copy(commit, 8 * MIB)?,
                welcome: welcome.as_deref().map(|w| copy(w, 8 * MIB)).transpose()?,
            })
        }
        _ => Err(Denied),
    }
}

#[derive(PartialEq)]
enum Phase {
    Start,
    Read,
    Commit,
    Done,
    Dead,
}

struct Turn<'a, S: Os> {
    os: &'a mut S,
    request: Request,
    held: Option<(S::Handle, Permit)>,
    phase: Phase,
    tick: u64,
    floor: u64,
}

impl<S: Os> Drop for Turn<'_, S> {
    fn drop(&mut self) {
        if let Some((h, _)) = self.held.take() {
            let _ = self.os.release(h, false);
        }
    }
}

impl<'a, S: Os> Turn<'a, S> {
    fn new(os: &'a mut S, request: Request) -> Self {
        Self {
            os,
            request,
            held: None,
            phase: Phase::Start,
            tick: 0,
            floor: 0,
        }
    }

    fn take(&mut self, phase: Phase) -> Result<()> {
        require(std::mem::replace(&mut self.phase, Phase::Dead) == phase)
    }

    fn live(&mut self, done: bool) -> Result<(&mut S, &S::Handle, Permit)> {
        let (h, g) = self.held.as_ref().ok_or(Denied)?;
        let l = self.os.live(h)?;
        let head = if done { Some(g.next()?) } else { g.previous };
        require(
            l.permit == *g
                && l.head == head
                && l.now >= self.tick
                && (g.issued..g.expires).contains(&l.now)
                && l.revoked_through >= self.floor
                && l.revoked_through < self.request.device_generation,
        )?;
        self.tick = l.now;
        self.floor = l.revoked_through;
        Ok((self.os, h, *g))
    }

    fn start(&mut self, peer: Peer, rev: u64, op: Option<&Operation<'_>>) -> Result<()> {
        self.take(Phase::Start)?;
        let b = Binding {
            request: self.request,
            peer,
            action: op.map_or(Action::Enroll, action),
        };
        b.valid()?;
        require(rev == self.request.revision)?;
        let input = command(b, op)?;
        self.held = Some(self.os.acquire(b)?);
        let (_, g) = self.held.as_ref().ok_or(Denied)?;
        g.validate(b)?;
        let (os, h, g) = self.live(false)?;
        os.verify(h, g, &input)?;
        drop(input);
        self.live(false)?;
        self.phase = if op.is_some() {
            Phase::Read
        } else {
            Phase::Commit
        };
        Ok(())
    }

    fn handoff(&mut self, give: impl FnOnce() -> Result<()>) -> Result<()> {
        self.take(Phase::Done)?;
        self.live(true)?;
        give()?;
        self.live(true)?;
        let (h, _) = self.held.take().ok_or(Denied)?;
        self.os.release(h, true)
    }
}

fn protected(state: &[u8], sealed: &[u8]) -> Result<()> {
    require(
        (state.len() + 16..=state.len() + 4096).contains(&sealed.len())
            && !sealed.starts_with(state)
            && !sealed.ends_with(state),
    )
}

fn snapshot(peer: Peer, v: &[u8]) -> Result<()> {
    require(
        (44..=MAX).contains(&v.len())
            && v.starts_with(&peer.device)
            && v[32..].starts_with(b"UTMLS\0\0\x01"),
    )
}

impl<S: Os> Vault for Turn<'_, S> {
    fn authorize_enrollment(&mut self, p: Peer) -> Result<()> {
        self.start(p, 0, None)
    }
    fn authorize(&mut self, p: Peer, r: u64, op: &Operation<'_>) -> Result<()> {
        self.start(p, r, Some(op))
    }

    fn read(&mut self, p: Peer, r: u64) -> Result<Bytes> {
        self.take(Phase::Read)?;
        let (os, h, g) = self.live(false)?;
        require(g.binding.peer == p && g.binding.request.revision == r)?;
        let state = os.load(h)?;
        require(Some(state.head) == g.previous && (60..=MAX + 4096).contains(&state.sealed.len()))?;
        let (os, h, _) = self.live(false)?;
        let plain = os.open(h, &state.head.aad(), &state.sealed)?;
        snapshot(p, &plain)?;
        protected(&plain, &state.sealed)?;
        self.live(false)?;
        self.phase = Phase::Commit;
        Ok(plain)
    }

    fn commit(&mut self, p: Peer, r: u64, n: u64, state: &[u8], out: &Output) -> Result<()> {
        self.take(Phase::Commit)?;
        let (os, h, g) = self.live(false)?;
        let head = g.next()?;
        require(
            p == g.binding.peer
                && r == g.binding.request.revision
                && n == head.binding.request.revision,
        )?;
        snapshot(p, state)?;
        let packet = publication(g.binding.action, out)?;
        let aad = head.aad();
        let sealed = os.seal(h, &aad, state)?;
        protected(state, &sealed)?;
        let (os, h, _) = self.live(false)?;
        require(os.open(h, &aad, &sealed)?.as_slice() == state)?;
        let update = Update {
            state: Stored { head, sealed },
            packet,
        };
        let (os, h, _) = self.live(false)?;
        let receipt = os.cas(h, g.previous, &update)?;
        let (os, h, _) = self.live(true)?;
        require((1..=4096).contains(&receipt.len()) && os.confirm(h, &receipt)? == update)?;
        self.live(true)?;
        self.phase = Phase::Done;
        Ok(())
    }
}

/// Only a synchronous protected consumer may receive decrypted data.
/// Public bytes remain in the verified outbox, including welcome packets.
pub enum Delivery<'a> {
    Queued(Id),
    Acknowledged(Id),
    Received(&'a [u8]),
}

pub fn enroll(
    os: &mut impl Os,
    request: Request,
    device: Id,
    give: impl FnOnce(Peer) -> Result<()>,
) -> Result<()> {
    require(request.revision == 0)?;
    let mut turn = Turn::new(os, request);
    let p = transaction::enroll(&mut turn, device)?;
    turn.handoff(|| give(p))
}

pub fn run(
    os: &mut impl Os,
    request: Request,
    local: Peer,
    op: Operation<'_>,
    give: impl FnOnce(Delivery<'_>) -> Result<()>,
) -> Result<()> {
    let mut turn = Turn::new(os, request);
    let out = transaction::run(&mut turn, local, request.revision, op)?;
    turn.handoff(|| {
        give(match &out {
            Output::Plaintext(m) => Delivery::Received(m),
            Output::Unit => Delivery::Acknowledged(request.outbound),
            _ => Delivery::Queued(request.outbound),
        })
    })
}
