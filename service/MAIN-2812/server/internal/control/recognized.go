package control

import (
	"context"
	"database/sql"
	"errors"
	"maps"
	"sync/atomic"
	"time"

	"ultratel.local/chat/internal/access"
	"ultratel.local/chat/internal/devices"
	"ultratel.local/chat/internal/identity"
)

// PINAuthorityDDL is installed offline after EntryClaimDDL. Provision
// recognition for existing enrolled installations from their real issuer.
const PINAuthorityDDL = `CREATE TABLE authority.known_installation(
 environment text NOT NULL, account_id text NOT NULL, generation bigint NOT NULL,
 installation text NOT NULL CHECK(installation ~ '^[A-Za-z0-9_-]{1,96}$'),
 device_id text NOT NULL CHECK(device_id ~ '^[A-Za-z0-9_-]{1,96}$'),
 PRIMARY KEY(environment,account_id,generation,installation),
 UNIQUE(environment,account_id,generation,device_id),
 FOREIGN KEY(environment,account_id,generation) REFERENCES authority.principal
);
CREATE TABLE authority.spent_pin(
 environment text NOT NULL, proof_ref text NOT NULL CHECK(proof_ref ~ '^[A-Za-z0-9_-]{1,96}$'),
 claim_id text NOT NULL, consumed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(environment,proof_ref), UNIQUE(environment,claim_id),
 FOREIGN KEY(environment,claim_id) REFERENCES authority.entry_claim
);
REVOKE ALL ON TABLE authority.known_installation,authority.spent_pin FROM PUBLIC;`

// PINAuthority binds independent credential and session issuers. Match must
// check the exact current operation, purpose, enrollment and policy in tx.
// The protected installation issuer assigns Grant.Device before admission.
// Handles changes the protected handle store only. The host owns projection.
// A fresh denial supplies only retirement keys, even for a previously live
// row. Retire dependent rights idempotently without requiring a live old
// session or issuing a handle for the proposed, unadmitted session.
type PINAuthority struct {
	Grant    identity.EntryGrant
	ProofRef string
	Vault    devices.RegistryVault
	Match    func(context.Context, *sql.Tx, identity.EntryGrant, access.Scope, string) (bool, bool, error)
	Handles  func(context.Context, *sql.Tx, Input, devices.Device, devices.Device, Result) error
	Restart  func(context.Context, *sql.Tx, identity.EntryGrant, access.Request, *RestartActor) error
	used     atomic.Bool
	turn     *recognitionTurn
}

// RestartActor is minted by SavePIN after replay of the one-use erase
// verdict. Its shared consumption flag makes copies single-use too.
// No caller can set the prior-revocation decision or supply a session.
type RestartActor struct {
	tx       *sql.Tx
	grant    identity.EntryGrant
	request  access.Request
	device   devices.Device
	session  string
	at       time.Time
	prior    bool
	first    bool
	consumed *atomic.Bool
}

// FirstObservation supplies an unpersisted device only to the writer
// of this transaction. It cannot consume the actor, issue a ticket, or
// replace a known registry row. Record must still call Consume.
func (a *RestartActor) FirstObservation(tx *sql.Tx, req access.Request) (devices.Device, bool) {
	if a == nil || !a.first || a.prior || a.session != "" || a.consumed == nil || a.consumed.Load() ||
		tx == nil || tx != a.tx || req != a.request || !a.device.PendingRestart(req.Scope) ||
		!a.at.Equal(a.device.Info.LastSeen) {
		return devices.Device{}, false
	}
	return a.device, true
}

// Consume returns only the acting session, if this was a session turn,
// and the exact server decision time for the sealed origin.
func (a *RestartActor) Consume(ctx context.Context, tx *sql.Tx, g identity.EntryGrant, req access.Request, d devices.Device) (string, time.Time, error) {
	if a == nil || a.consumed == nil || a.tx != tx || tx == nil || a.request != req || a.device != d ||
		a.at.IsZero() || d.Remote || d.Revoked != a.prior || d.ID != req.Scope.Device ||
		a.session != "" && (a.prior || d.Session != a.session || d.Unlocked) ||
		g.Action != "unlock" || a.grant.Action != g.Action || a.grant.Environment != g.Environment ||
		a.grant.Device != g.Device || a.grant.Installation != g.Installation || a.grant.Operation != g.Operation ||
		a.grant.ClaimID != g.ClaimID || a.grant.Binding != g.Binding || a.grant.Until != g.Until ||
		// The claim lifetime and verification-flow lifetime are independent.
		// Neither can be changed or cleared by the origin writer. The caller
		// cannot replace our policy callback, even with an identical claim.
		a.grant.FlowUntil != g.FlowUntil || g.Revalidate == nil ||
		a.grant.Check(ctx, tx) != nil || !a.consumed.CompareAndSwap(false, true) {
		return "", time.Time{}, identity.Denied
	}
	return a.session, a.at, nil
}

type recognitionTurn struct {
	ctx                 context.Context
	tx                  *sql.Tx
	grant               identity.EntryGrant
	input               Input
	before              devices.Registry
	version             uint64
	known, open, erase  bool
	recognized, applied atomic.Bool
}

func (t *recognitionTurn) Recognize(s access.Scope, op string) (string, bool, error) {
	if t == nil || !t.recognized.CompareAndSwap(false, true) || s.Device != "" || op != t.input.Operation || t.input.NewSession == "" || t.grant.Check(t.ctx, t.tx) != nil {
		return "", false, identity.Denied
	}
	s.Device = t.grant.Device
	if s != t.input.Scope {
		return "", false, identity.Stale
	}
	return s.Device, t.known, nil
}

// Classifier also serves a fresh unlock-only beginEdit operation. The same
// proof reference can never be used in another scope, role or command.
func (p *PINAuthority) Classifier(ctx context.Context, tx *sql.Tx, s access.Scope) (access.Verifier, error) {
	if p == nil || !p.used.CompareAndSwap(false, true) || p.Match == nil || !pinReference.MatchString(p.ProofRef) || !s.Valid() {
		return nil, identity.Unavailable
	}
	g, ref, match := p.Grant, p.ProofRef, p.Match
	if g.Device != s.Device || g.Environment != p.Vault.Environment || g.Action != "unlock" && g.Action != "beginEdit" || g.Check(ctx, tx) != nil {
		return nil, identity.Denied
	}
	reg, version, err := p.Vault.Load(ctx, tx, s)
	if err != nil || reg.Scope(s.Device) != s {
		return nil, identity.Stale
	}
	// Unlock admits first observations through Acquire. An edit is
	// different: its device MUST already be unlocked on this exact
	// installation. The registry lock and serializable unique pairing
	// remain in force until the surrounding edit turn commits.
	vault := p.Vault
	knownEdit := func() bool {
		if g.Action != "beginEdit" {
			return true
		}
		d, ok := reg.Machines[s.Device]
		if !ok || d.ID != s.Device || !d.Unlocked || d.Revoked || d.Remote || d.Session == "" {
			return false
		}
		t := devices.Ticket{Scope: s, Epoch: d.Epoch, Session: d.Session}
		var one int
		const pair = `SELECT 1 FROM authority.known_installation WHERE environment=$1 AND account_id=$2
 AND generation=$3 AND device_id=$4 AND installation=$5 AND current_setting('transaction_isolation')='serializable'`
		if tx.QueryRowContext(ctx, pair, g.Environment, s.Account, s.Generation, s.Device, g.Installation).Scan(&one) != nil || one != 1 {
			return false
		}
		at, err := vault.CheckTicket(ctx, tx, reg, t)
		return err == nil && reg.Authorize(t, at) && !at.IsZero() && at.Before(g.Until) && at.Before(g.FlowUntil)
	}
	if !knownEdit() {
		return nil, identity.Denied
	}
	turn := &recognitionTurn{ctx: ctx, tx: tx, grant: g, before: reg, version: version}
	classifier := access.NewClassifier(s, g.Operation, reg.EraseSet, func(scope access.Scope, op string) (bool, bool, error) {
		if op != g.Operation || scope != s || g.Check(ctx, tx) != nil || !knownEdit() {
			return false, false, identity.Denied
		}
		const claim = `INSERT INTO authority.spent_pin(environment,proof_ref,claim_id)
  SELECT environment,$3,claim_id FROM authority.entry_claim WHERE environment=$1 AND claim_id=$2
  AND device=$4 AND installation=$5 AND action=$6 AND binding=$7 AND until_at>clock_timestamp() AND finalized_at IS NULL
  AND admitted_tx=pg_current_xact_id()
  ON CONFLICT DO NOTHING`
		if err := pinInsert(ctx, tx, claim, g.Environment, g.ClaimID, ref, g.Device, g.Installation, g.Action, g.Binding); err != nil {
			return false, false, identity.Denied
		}
		open, erase, err := match(ctx, tx, g, scope, ref)
		if err != nil || g.Check(ctx, tx) != nil || !knownEdit() {
			return false, false, identity.Unavailable
		}
		if g.Action == "unlock" && !(erase && (!reg.EraseSet || open)) {
			turn.open, turn.erase = open, erase
			p.turn = turn
		}
		return open, erase, nil
	})
	if g.Action == "unlock" {
		p.turn = turn
	}
	return classifier, nil
}

func (p *PINAuthority) Acquire(ctx context.Context, tx *sql.Tx, in Input) (access.Verifier, DeviceRecognition, error) {
	if p == nil || in.Operation != p.Grant.Operation || p.Grant.Action != "unlock" || p.Handles == nil || p.Restart == nil {
		return nil, nil, identity.Denied
	}
	proof, err := p.Classifier(ctx, tx, in.Scope)
	if err != nil {
		return nil, nil, err
	}
	t := p.turn
	// Blocked gates never invoke ClassifyOnce. In that case do not retain
	// transaction-bound recognition or verifier state in the authority.
	p.turn = nil
	t.input = in
	s, g := in.Scope, t.grant
	var device, installation string
	// RegistryVault.Load already holds the mutable registry FOR UPDATE.
	// This mapping is INSERT/SELECT only. The serializable snapshot plus
	// both unique keys reject a competing insertion on either identifier.
	const q = `SELECT device_id,installation FROM authority.known_installation
 WHERE environment=$1 AND account_id=$2 AND generation=$3
 AND (installation=$4 OR device_id=$5) AND current_setting('transaction_isolation')='serializable'`
	err = tx.QueryRowContext(ctx, q, g.Environment, s.Account, s.Generation, g.Installation, s.Device).Scan(&device, &installation)
	_, exists := t.before.Machines[s.Device]
	switch {
	case errors.Is(err, sql.ErrNoRows):
		if exists || in.NewSession == "" {
			return nil, nil, identity.Denied
		}
	case err != nil:
		return nil, nil, identity.Unavailable
	case !exists || device != s.Device || installation != g.Installation:
		return nil, nil, identity.Stale
	default:
		t.known = true
	}
	if in.NewSession == "" {
		if !t.before.Current(in.Current) || in.Current.Scope != s {
			return nil, nil, identity.Stale
		}
		return proof, nil, nil
	}
	if in.Current != (devices.Ticket{}) {
		return nil, nil, identity.Denied
	}
	return proof, t, nil
}

func (p *PINAuthority) Apply(ctx context.Context, tx *sql.Tx, in Input, m Mutation) error {
	if p == nil || p.turn == nil {
		return identity.Unavailable
	}
	t := p.turn
	if !t.applied.CompareAndSwap(false, true) || t.tx != tx || t.input != in || t.grant.Check(ctx, tx) != nil ||
		in.NewSession != "" && !t.recognized.Load() {
		return identity.Denied
	}
	p.turn = nil
	g, s := t.grant, in.Scope
	old, next := t.before.Machines[s.Device], m.Next.Registry.Machines[s.Device]
	at := m.AttemptedAt()
	if !s.Valid() || !pinDecisionAt(at, old) || m.Next.Registry.Owner != t.before.Owner || m.Next.Registry.Scope(s.Device) != s || m.Next.Registry.EraseSet != t.before.EraseSet {
		return identity.Stale
	}
	// A fresh erase cannot convert a failed or open verdict into a
	// restart, or replace an existing installation with a pending one.
	if t.erase != (m.Reply.Status == access.Restart) || t.open != (m.Reply.Status == access.Open) {
		return identity.Denied
	}
	if !t.erase && !t.open {
		now, err := pinClock(ctx, tx)
		if err != nil || at.After(now) || !now.Before(g.Until) || m.Reply.Status != access.Wrong && m.Reply.Status != access.Timed ||
			m.Reply.Ticket != (devices.Ticket{}) || m.Reply.Restart != nil || m.actor != nil ||
			m.Reply.Until != next.Attempts.Until || (m.Reply.Status == access.Timed) != !next.Attempts.Until.IsZero() ||
			!devices.ValidPINFailure(s, old, next, at) || old.Revoked && (!t.known || in.NewSession == "" ||
			in.NewSession == old.Session || in.Current != (devices.Ticket{}) || !next.PendingRetry()) {
			return identity.Denied
		}
		// Verify the decision and its asserted history mode on the detached
		// handoff as well. A QR approval is not email verification.
		if historicalPINDenial(in, next, m.Reply) {
			when, historical := m.PINProjection(in)
			if !t.known || !when.Equal(at) || !m.Next.Flow.MatchesDevice(s.Device, in.Info.Platform) ||
				!m.Next.Flow.CanEnterPIN(now, t.before.Owner, s.Device) {
				return identity.Denied
			}
			if historical {
				if !m.verifiedLogin || m.Next.Flow.MatchesPINClass("qr", in.Info.Platform) {
					return identity.Denied
				}
			} else {
				if m.verifiedLogin || !m.Next.Flow.MatchesPINClass("qr", in.Info.Platform) {
					return identity.Denied
				}
				deadline, err := devices.PINProjectionDeadline(ctx, tx, g.Environment, s, next)
				if err != nil || !now.Before(deadline) {
					return identity.Denied
				}
			}
		}
		// SavePINFailure must already have applied this proof once, at
		// the locked instant, to this exact successor of the loaded row.
		const applied = `SELECT 1 FROM authority.applied_pin_failure f
 JOIN authority.registry r USING(environment,account_id,generation)
 WHERE f.environment=$1 AND f.claim_id=$2 AND f.account_id=$3 AND f.generation=$4
 AND f.pin_epoch=$5 AND f.device=$6 AND f.decided_at=$7 AND f.failures=$8
 AND f.target_version=$9 AND r.version=f.target_version AND f.xmin=pg_current_xact_id()::xid`
		var one int
		if tx.QueryRowContext(ctx, applied, g.Environment, g.ClaimID, s.Account, s.Generation, s.PinEpoch,
			s.Device, at, next.Attempts.Failures, t.version+1).Scan(&one) != nil || one != 1 || ctx.Err() != nil {
			return identity.Stale
		}
	}
	if t.open {
		// Q110 permits a new OTP-authenticated login, never reuse of a
		// revoked ticket. Rebuild the exact granted successor independently
		// of both the classifier and the callback's mutable registry map.
		want := t.before.Copy()
		var ticket devices.Ticket
		var err error
		if in.NewSession != "" {
			if in.Current != (devices.Ticket{}) || old.Remote || old.Revoked && (!t.known || old.Info.Platform != in.Info.Platform ||
				!m.verifiedLogin || m.Next.Flow.Step() != identity.Done || !m.Next.Flow.MatchesDevice(s.Device, in.Info.Platform) || in.NewSession == old.Session) {
				return identity.Denied
			}
			ticket, err = want.Admit(s, in.NewSession, in.Info, at)
		} else {
			if old.Revoked || old.Remote || in.Current.Scope != s || !t.known {
				return identity.Denied
			}
			ticket, err = want.Reopen(in.Current, at)
		}
		if err != nil || ticket != m.Reply.Ticket || !maps.Equal(want.Machines, m.Next.Registry.Machines) ||
			!m.Reply.Until.IsZero() || !want.Authorize(ticket, at) || g.Check(ctx, tx) != nil {
			return identity.Denied
		}
		if next.Revoked || !next.Unlocked || !next.Info.LastSeen.Equal(at) || m.Reply.Ticket.Scope != s || !m.Next.Registry.Current(m.Reply.Ticket) ||
			m.Reply.Restart != nil || m.actor != nil || old.Revoked && (in.NewSession == "" ||
			in.NewSession == old.Session || next.Session != in.NewSession || in.Current != (devices.Ticket{})) {
			return identity.Denied
		}
	}
	if t.erase {
		if m.Reply.Restart == nil || *m.Reply.Restart != (access.Request{Scope: s, Operation: in.Operation}) ||
			m.Reply.Ticket != (devices.Ticket{}) || !t.before.EraseSet || !m.Next.Registry.EraseSet ||
			m.actor == nil || !m.actor.at.Equal(at) || m.actor.first != !t.known || m.actor.device != next || m.actor.session != in.Current.Session ||
			next.ID != s.Device || next.Remote || next.Info.Platform != in.Info.Platform ||
			next.Revoked && (!m.actor.prior || in.NewSession == "" || !t.known || !old.Revoked) ||
			in.NewSession != "" && t.known && old != next {
			return identity.Denied
		}
	}
	if !t.known {
		if next.ID != s.Device || next.Revision == 0 || next.Revoked || in.NewSession == "" ||
			t.erase != next.PendingRestart(s) {
			return identity.Denied
		}
		if err := pinInsert(ctx, tx, `INSERT INTO authority.known_installation(environment,account_id,generation,installation,device_id)
  VALUES($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING`, g.Environment, s.Account, s.Generation, g.Installation, s.Device); err != nil {
			return err
		}
	}
	if old != next {
		// First observation and revoked failures have no live handle
		// to issue, retire or hand to a callback.
		if next.Session != "" && !next.Revoked && (g.Check(ctx, tx) != nil ||
			p.Handles(ctx, tx, in, old, next, copyPINResult(m.Reply)) != nil || g.Check(ctx, tx) != nil) {
			return identity.Unavailable
		}
		count := 0
		for _, d := range m.Next.Registry.Machines {
			if d.Session != "" && !d.Revoked {
				count++
			}
		}
		const save = `UPDATE d1.accounts SET devices=$3,version=version+1
  WHERE id=$1 AND generation=$2 AND status='active' AND $3=(SELECT count(*) FROM authority.device
  WHERE environment=$4 AND account_id=$1 AND generation=$2 AND NOT revoked AND session_digest IS NOT NULL)`
		if err := pinInsert(ctx, tx, save, s.Account, s.Generation, count, g.Environment); err != nil {
			return err
		}
	}
	if t.erase {
		if err := p.Restart(ctx, tx, g, *m.Reply.Restart, m.actor); err != nil {
			return err
		}
	}
	// Recheck the exact immutable pair after any insertion and callbacks,
	// still under this writer's registry lock. Never retry a conflict.
	var one int
	const check = `SELECT 1 FROM authority.known_installation
 WHERE environment=$1 AND account_id=$2 AND generation=$3 AND installation=$4 AND device_id=$5
 AND current_setting('transaction_isolation')='serializable'`
	if tx.QueryRowContext(ctx, check, g.Environment, s.Account, s.Generation, g.Installation, s.Device).Scan(&one) != nil || one != 1 {
		return identity.Stale
	}
	return g.Check(ctx, tx)
}
