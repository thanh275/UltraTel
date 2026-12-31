package control

import (
	"context"
	"database/sql"
	"encoding/json"
	"reflect"
	"slices"
	"sync/atomic"
	"time"

	"ultratel.local/chat/internal/access"
	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
	"ultratel.local/chat/internal/identity"
	"ultratel.local/chat/internal/notify"
)

// SQLPINRows is one verified session or workspace/QR admission. Revision
// identifies the current device in session mode and the flow for fresh PIN.
// ControlRevision is the previous signed installation counter, independently
// matched by admission to the exact unlock request's revision.
// Acquire binds the credential authority and installation to this transaction.
// Apply must atomically store recognition (even after a first failure), D1
// count, protected handle issuance/retirement, dependent rights and restart
// intent. Neither callback may perform external I/O or write authority.device.
type SQLPINRows struct {
	Grant           identity.EntryGrant
	Vault           devices.RegistryVault
	Flows           identity.FlowVault
	Journal         PINJournal
	FlowID, Class   string
	Revision        uint64
	ControlRevision uint64
	Input           Input
	Acquire         func(context.Context, *sql.Tx, Input) (access.Verifier, DeviceRecognition, error)
	Apply           func(context.Context, *sql.Tx, Input, Mutation) error

	used atomic.Bool
	turn *sqlPINTurn
}

var _ BoundPINRows = (*SQLPINRows)(nil)

type sqlPINTurn struct {
	tx                        *sql.Tx
	grant                     identity.EntryGrant
	control                   *identity.ControlTurn
	vault                     devices.RegistryVault
	flows                     identity.FlowVault
	journal                   PINJournal
	apply                     func(context.Context, *sql.Tx, Input, Mutation) error
	id, event                 string
	input                     Input
	before                    Snapshot
	at, priorUntil            time.Time
	revision, registryVersion uint64
	proof                     *classifiedPIN
	outcome                   Result
	after                     Snapshot
	encoded                   []byte
	recipients                int
	saved, verifiedMail       bool
}

// Remember only the transaction-local verdict until SavePIN, so a caller
// cannot persist a success without actually consuming the bound proof.
// A distinct immutable decision object belongs to exactly one SQL turn.
// It travels with the classified proof even when a blocked gate never calls it.
type pinObservation struct {
	input Input
	at    time.Time
	flow  identity.Flow
	owner identity.Owner
	login bool
}

func (t *sqlPINTurn) observePIN() {
	t.proof.observation = &pinObservation{input: t.input, at: t.at, flow: t.before.Flow, owner: t.before.Registry.Owner, login: t.loginVerified()}
}

func decisionObservation(proof access.Verifier) (*pinObservation, bool) {
	switch p := proof.(type) {
	case *classifiedPIN:
		if p != nil && p.observation != nil && !p.used.Load() {
			return p.observation, true
		}
		return nil, false
	case mobileProof:
		l := p.ledger
		if l != nil && l.owner != nil && !l.closed && !l.projected && l.evaluated && l.turn != nil && l.turn.tx != nil && l.tx == l.turn.tx &&
			p.proof != nil && l.turn.proof == p.proof && l.turn.verifiedMail && p.proof.observation != nil &&
			p.proof.observation.login && !p.proof.used.Load() && l.owner.live(l.owner.ctx, l.db, l.source.Binding) {
			return p.proof.observation, true
		}
		return nil, false
	}
	// Other domain implementations receive no SQL login privileges.
	return nil, true
}

type classifiedPIN struct {
	observation *pinObservation
	used        atomic.Bool
	scope       access.Scope
	operation   string
	authority   access.Verifier
	role        access.Role
}

func (p *classifiedPIN) ClassifyOnce(s access.Scope, op string) (access.Role, error) {
	if p == nil || !p.used.CompareAndSwap(false, true) || missingPINValue(p.authority) || p.scope != s || p.operation != op {
		return access.Invalid, identity.Denied
	}
	proof := p.authority
	p.authority = nil
	role, err := proof.ClassifyOnce(s, op)
	if err != nil || role != access.NoMatch && role != access.UnlockRole && role != access.RestartRole {
		return access.Invalid, identity.Denied
	}
	p.role = role
	return role, nil
}

func pinDecisionAt(at time.Time, d devices.Device) bool {
	return at.After(time.Unix(0, 0)) && at.Year() <= 9999 && at.Nanosecond()%1000 == 0 &&
		!at.Before(d.Info.LastSeen) && (d.Attempts.RevokedFailureAt == 0 ||
		d.PendingRetry() && d.Attempts.RevokedFailureAt <= at.UnixMicro())
}

func pinClock(ctx context.Context, tx *sql.Tx) (time.Time, error) {
	var at time.Time
	if missingPINValue(ctx) || ctx.Err() != nil || tx == nil || tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&at) != nil ||
		at.IsZero() || ctx.Err() != nil {
		return time.Time{}, identity.Unavailable
	}
	return at.UTC(), nil
}

// Snapshot any retained session before borrowing the verifier. Its expiry
// is immutable on a denial, even if it passes during classification.
func priorPINExpiry(ctx context.Context, tx *sql.Tx, env string, in Input, reg devices.Registry) (time.Time, error) {
	old := reg.Machines[in.Scope.Device]
	if in.NewSession == "" || old.Revoked || old.Session == "" {
		return time.Time{}, nil
	}
	if in.Current != (devices.Ticket{}) || old.Session == in.NewSession {
		return time.Time{}, identity.Denied
	}
	return devices.PINProjectionDeadline(ctx, tx, env, in.Scope, old)
}

func (r *SQLPINRows) LockPIN(ctx context.Context, tx *sql.Tx, key string) (LockedPIN, error) {
	var zero LockedPIN
	if r == nil || !r.used.CompareAndSwap(false, true) || r.Acquire == nil || r.Apply == nil || r.Journal.Seal == nil {
		return zero, identity.Unavailable
	}
	g, in := r.Grant, r.Input
	vault, flows, journal := r.Vault, r.Flows, r.Journal
	flowID, class, revision, previous := r.FlowID, r.Class, r.Revision, r.ControlRevision
	acquire, apply := r.Acquire, r.Apply
	fresh := in.NewSession != ""
	if key != in.Operation || !in.Scope.Valid() || g.Device != in.Scope.Device || vault.Environment != g.Environment ||
		journal.Environment != g.Environment || revision == 0 || revision > 9007199254740991 ||
		previous == 0 || previous >= 9007199254740991 ||
		fresh && (flowID == "" || flows.Environment != g.Environment || in.Current != (devices.Ticket{})) ||
		!fresh && (flowID != "" || class != "session" || in.Current.Scope != in.Scope) {
		return zero, identity.Denied
	}
	claimed, err := g.Claim(ctx, tx, key, "unlock")
	if err != nil {
		return zero, err
	}
	reg, version, err := vault.Load(ctx, tx, in.Scope)
	if err != nil {
		return zero, err
	}
	var flow identity.Flow
	if fresh {
		if old := reg.Machines[g.Device]; old.Revoked && (class != "login" || old.Info.Platform != in.Info.Platform) {
			return zero, identity.Denied
		}
		var n uint64
		flow, n, err = flows.Load(ctx, tx, flowID)
		if err != nil || n != revision || !flow.MatchesPINClass(class, in.Info.Platform) ||
			!flow.MatchesDevice(g.Device, in.Info.Platform) {
			return zero, identity.Stale
		}
		for _, m := range reg.Machines {
			if m.Session == in.NewSession {
				return zero, identity.Stale
			}
		}
	} else {
		if !reg.Current(in.Current) || reg.Machines[g.Device].Revision != revision || reg.Machines[g.Device].Info.Platform != in.Info.Platform {
			return zero, identity.Stale
		}
		if _, err := vault.CheckTicket(ctx, tx, reg, in.Current); err != nil {
			return zero, err
		}
	}
	control, err := g.LockControlRevision(ctx, tx, previous)
	if err != nil {
		return zero, err
	}
	if fresh {
		now, err := pinClock(ctx, tx)
		if err != nil || !now.Before(g.Until) || !flow.CanEnterPIN(now, reg.Owner, g.Device) {
			return zero, identity.Denied
		}
	}
	// A retained desktop session may be history only after a fresh
	// independently verified login. Validate QR against the live original
	// before the verifier is borrowed, and again at the end of the turn.
	priorUntil, err := priorPINExpiry(ctx, tx, g.Environment, in, reg)
	if err != nil {
		return zero, err
	}
	// Require the retained QR deadline through commit. Both unconditional
	// constraint triggers now validate every control write using the exact
	// pinned function even after this transaction leaves the host callback.
	if fresh && class == "qr" && !priorUntil.IsZero() {
		if g.Until.After(priorUntil) || identity.RequireControlDeadline(ctx, tx) != nil {
			return zero, identity.Denied
		}
	}
	proof, recognition, err := acquire(ctx, tx, in)
	if err != nil || missingPINValue(proof) || fresh && missingPINValue(recognition) || !fresh && !missingPINValue(recognition) {
		return zero, identity.Unavailable
	}
	event, err := c.NewEventID()
	if err != nil || g.Check(ctx, tx) != nil {
		return zero, identity.Unavailable
	}
	at, err := pinClock(ctx, tx)
	if err != nil || !at.Before(g.Until) || fresh && !flow.CanEnterPIN(at, reg.Owner, g.Device) {
		return zero, identity.Denied
	}
	if fresh && !priorUntil.IsZero() && class != "login" && !at.Before(priorUntil) {
		return zero, identity.Expired
	}
	if !fresh {
		at, err = vault.CheckTicket(ctx, tx, reg, in.Current)
		if err != nil || !at.Before(g.Until) {
			return zero, identity.Denied
		}
	}
	if at.Before(claimed) || !pinDecisionAt(at, reg.Machines[g.Device]) {
		return zero, identity.Stale
	}
	p := &classifiedPIN{scope: in.Scope, operation: key, authority: proof}
	r.turn = &sqlPINTurn{tx: tx, grant: g, control: control, vault: vault, flows: flows, journal: journal, apply: apply, id: flowID,
		event: event, input: in, before: Snapshot{Registry: reg, Flow: flow}, at: at, priorUntil: priorUntil, revision: revision, registryVersion: version, proof: p}
	r.turn.observePIN()
	return LockedPIN{Input: in, Snapshot: Snapshot{Registry: reg.Copy(), Flow: flow}, At: at, EventID: event, Proof: p, Binding: recognition}, nil
}

// Only a protected login with current mail verification may act on a
// previously revoked installation. Never authorize its historical ticket.
func (t *sqlPINTurn) loginVerified() bool {
	in := t.input
	id := in.Scope.Device
	return t.id != "" && in.NewSession != "" && in.Current == (devices.Ticket{}) &&
		t.before.Flow.MatchesDevice(id, in.Info.Platform) && t.before.Flow.CanEnterPIN(t.at, t.before.Registry.Owner, id) &&
		(t.verifiedMail && (in.Info.Platform == "IP" || in.Info.Platform == "AN") ||
			!t.verifiedMail && t.before.Flow.MatchesPINClass("login", in.Info.Platform))
}

func (t *sqlPINTurn) priorRevocation(d devices.Device) bool {
	in, old := t.input, t.before.Registry
	return t.id != "" && in.NewSession != "" && in.Current == (devices.Ticket{}) &&
		(t.verifiedMail || t.before.Flow.MatchesPINClass("login", in.Info.Platform)) &&
		d.Revoked && !d.Remote && !d.Unlocked && d.ID == in.Scope.Device && d.Info.Platform == in.Info.Platform &&
		old.Machines[d.ID] == d && old.EraseSet && old.Scope(d.ID) == in.Scope && pinDecisionAt(t.at, d) &&
		in.NewSession != d.Session &&
		t.before.Flow.CanEnterPIN(t.at, old.Owner, d.ID) && !t.at.Before(d.Attempts.Until)
}

func (t *sqlPINTurn) verdict(m Mutation, alerts []notify.PINAlert) bool {
	id := t.input.Scope.Device
	old := t.before.Registry
	at, history := m.PINProjection(t.input)
	if !at.Equal(t.at) || !pinDecisionAt(t.at, old.Machines[id]) || history && (t.id == "" || t.priorUntil.IsZero()) {
		return false
	}
	gate := old.State(id)
	if t.id != "" && gate.Revoked {
		before := old.Machines[id]
		if t.input.Current != (devices.Ticket{}) || t.input.NewSession == "" || t.input.NewSession == before.Session ||
			before.ID != id || before.Info.Platform != t.input.Info.Platform || before.Unlocked ||
			!t.verifiedMail && !t.before.Flow.MatchesPINClass("login", t.input.Info.Platform) ||
			!t.before.Flow.CanEnterPIN(t.at, old.Owner, id) {
			return false
		}
		gate.Revoked = false // This challenge cannot revive the machine.
	}
	status := m.Reply.Status
	next := m.Next.Registry
	if next.Owner != old.Owner || next.EraseSet != old.EraseSet || next.Machines == nil ||
		status != access.Open && m.Reply.Ticket != (devices.Ticket{}) ||
		status != access.Restart && m.Reply.Restart != nil {
		return false
	}
	for key, d := range old.Machines {
		if key != id && next.Machines[key] != d {
			return false
		}
	}
	for key := range next.Machines {
		if _, ok := old.Machines[key]; !ok && key != id {
			return false
		}
	}
	if block := gate.Block(t.at); block != access.Open {
		return (block == access.RemoteLocked || block == access.Timed) && status == block && !t.proof.used.Load() && t.proof.role == access.Invalid &&
			t.proof.authority != nil && reflect.DeepEqual(old, next) && m.Reply.Until == gate.Attempts.Until && alerts == nil
	}
	if !t.proof.used.Load() || t.proof.authority != nil {
		return false
	}
	switch t.proof.role {
	case access.UnlockRole:
		want := old.Copy()
		var ticket devices.Ticket
		var err error
		if t.id == "" {
			ticket, err = want.Reopen(t.input.Current, t.at)
		} else {
			ticket, err = want.Admit(t.input.Scope, t.input.NewSession, t.input.Info, t.at)
		}
		return err == nil && status == access.Open && ticket == m.Reply.Ticket && m.Reply.Until.IsZero() &&
			alerts == nil && next.Authorize(ticket, t.at) && reflect.DeepEqual(want, next)
	case access.RestartRole:
		want := old.Copy()
		if t.id != "" {
			if want.ObserveFlowRestart(t.input.Scope, t.input.Info, t.at, t.before.Flow) != nil ||
				next.Machines[id].Revoked && !t.priorRevocation(next.Machines[id]) {
				return false
			}
		} else if want.Relock(t.input.Current) != nil {
			return false
		}
		return t.proof.used.Load() && old.EraseSet && status == access.Restart && alerts == nil && m.Reply.Until == gate.Attempts.Until &&
			m.Reply.Restart != nil && *m.Reply.Restart == (access.Request{Scope: t.input.Scope, Operation: t.input.Operation}) &&
			reflect.DeepEqual(want, next)
	case access.NoMatch:
		// Replay the entire server decision, including the exact penalty
		// tier and deadline. Reject a substituted ticket or device delta.
		want := old.Copy()
		failed, err := want.RecordPINFailure(t.input.Scope, t.input.Info, t.at, t.id != "")
		expected := access.Wrong
		if t.at.Before(failed.Attempts.Until) {
			expected = access.Timed
		}
		return err == nil && status == expected && m.Reply.Until == failed.Attempts.Until &&
			(alerts != nil) == failed.Notify && reflect.DeepEqual(want, next)
	}
	return false
}

func pinOutcome(reply Result, revision uint64, at time.Time) (map[string]any, error) {
	if revision == 0 || revision > 9007199254740991 {
		return nil, identity.Stale
	}
	data := map[string]any{"server_time": at.UnixMilli(), "control_revision": int64(revision)}
	switch reply.Status {
	case access.Open:
		data["state"] = "open"
		data["epoch"] = int64(reply.Ticket.Epoch)
		data["generation"] = int64(reply.Ticket.Scope.Generation)
		data["pin_epoch"] = int64(reply.Ticket.Scope.PinEpoch)
	case access.Timed:
		data["state"] = "timed"
		data["locked_until"] = reply.Until.UnixMilli()
	case access.RemoteLocked:
		data["state"] = "locked"
	case access.Wrong:
		data["state"] = "wrong"
	case access.Restart:
		data["state"] = "start_over"
	default:
		return nil, identity.Denied
	}
	return data, nil
}

func copyPINResult(v Result) Result {
	if v.Restart != nil {
		a := *v.Restart
		v.Restart = &a
	}
	return v
}

func (r *SQLPINRows) SavePIN(ctx context.Context, tx *sql.Tx, key string, m Mutation, alerts []notify.PINAlert, notices []LoginNotice) (int64, error) {
	if r == nil || r.turn == nil {
		return 0, identity.Unavailable
	}
	t := r.turn
	r.turn = nil
	if t.saved || t.tx != tx || t.grant.Operation != key || t.control == nil ||
		t.proof == nil || t.apply == nil || m.Next.Registry.Machines == nil {
		return 0, identity.Denied
	}
	// Callbacks may retain their own inputs or change the caller's slices.
	// Freeze the entire validated mutation before the first reauthorization.
	m.Next.Registry = m.Next.Registry.Copy()
	m.Reply = copyPINResult(m.Reply)
	m.Outbox = slices.Clone(m.Outbox)
	alerts, notices = slices.Clone(alerts), slices.Clone(notices)
	// Preserve a planned empty event even when an intermediate copy
	// normalized the empty recipient slice to nil. The journal will
	// independently check every eligible original session and scope.
	if alerts == nil && t.proof.used.Load() && t.proof.role == access.NoMatch {
		id := t.input.Scope.Device
		n := m.Next.Registry.Machines[id].Attempts.Failures
		if n == 1 || n == 2 || n == 5 || n == 10 || n >= 15 {
			for other, d := range m.Next.Registry.Machines {
				if other != id && d.Session != "" && !d.Remote && !d.Revoked {
					return 0, identity.Denied
				}
			}
			alerts = make([]notify.PINAlert, 0)
		}
	}
	o := t.proof.observation
	if o == nil || m.observation != o || o.input != t.input || o.at != t.at || o.owner != t.before.Registry.Owner ||
		o.flow != t.before.Flow || o.login != t.loginVerified() || m.verifiedLogin != o.login {
		return 0, identity.Denied
	}
	if !t.verdict(m, alerts) {
		return 0, identity.Denied
	}
	// A Timed reply can also come from an already blocked gate. Only a
	// consumed NoMatch verdict may advance the penalty.
	failed := t.proof.role == access.NoMatch
	// A blocked gate deliberately skipped classification. Retire the borrowed
	// verifier here so it cannot be consumed after this decision.
	t.proof.used.Store(true)
	t.proof.authority = nil
	t.proof = nil
	if err := t.grant.Check(ctx, tx); err != nil {
		return 0, err
	}
	in := t.input
	id := in.Scope.Device
	flow := t.before.Flow
	consumed := t.id != "" && (m.Reply.Status == access.Open || m.Reply.Status == access.Restart)
	if consumed && flow.Consume(t.at, t.before.Registry.Owner, id) != nil {
		return 0, identity.Stale
	}
	if m.Next.Flow != flow {
		return 0, identity.Stale
	}
	if consumed {
		if err := t.flows.Save(ctx, tx, t.id, t.revision, flow); err != nil {
			return 0, err
		}
		t.revision++
	}
	// host.guardPIN already verified the transition and updated authority.device.
	reg := m.Next.Registry.Copy()
	old, next := t.before.Registry.Machines[id], reg.Machines[id]
	firstObservation := old != next && t.id != "" && m.Reply.Status == access.Restart
	if old != next {
		if old.Session != "" && !old.Revoked && (old.Epoch != next.Epoch || old.Session != next.Session || old.Unlocked && !next.Unlocked) {
			if err := t.vault.RetireLeases(ctx, tx, devices.Ticket{Scope: in.Scope, Epoch: old.Epoch, Session: old.Session}); err != nil {
				return 0, err
			}
		}
		if !firstObservation {
			var err error
			if failed {
				err = t.vault.SavePINFailure(ctx, tx, in.Scope, t.registryVersion, reg, t.grant, t.at)
			} else {
				err = t.vault.Save(ctx, tx, in.Scope, t.registryVersion, reg)
			}
			if err != nil {
				return 0, err
			}
			t.registryVersion++
		}
	}
	if old != next || m.Reply.Status == access.Restart {
		detached := Mutation{Next: Snapshot{Registry: reg.Copy(), Flow: flow}, Reply: copyPINResult(m.Reply), Outbox: slices.Clone(m.Outbox), attemptedAt: m.attemptedAt}
		// Authenticate both entry paths before handing off a new ticket.
		// The flow is already consumed in detached.Next. Use the locked
		// preimage and the independent mobile-mail admission, never a QR.
		detached.verifiedLogin = m.verifiedLogin
		detached.pinInput = m.pinInput
		detached.observation = m.observation
		var used atomic.Bool
		if m.Reply.Status == access.Restart {
			// Current is empty for every fresh flow, even when an old
			// device happens to retain a session in its protected history.
			detached.actor = &RestartActor{tx: tx, grant: t.grant, request: *m.Reply.Restart,
				device: next, session: in.Current.Session, at: t.at, prior: t.priorRevocation(next), first: firstObservation, consumed: &used}
		}
		if t.apply(ctx, tx, in, detached) != nil || ctx.Err() != nil ||
			m.Reply.Status == access.Restart && !used.Load() {
			return 0, identity.Unavailable
		}
	}
	// Require the recognition pair AND the origin sealed by the
	// actor consumer. A spent PIN by itself is not erase authority.
	if firstObservation {
		if err := t.vault.SaveRestartObservation(ctx, tx, in.Scope, t.registryVersion, reg, t.grant); err != nil {
			return 0, err
		}
		t.registryVersion++
	}
	if err := t.journal.Store(ctx, tx, t.grant.ClaimID, t.event, in, m, alerts, notices); err != nil {
		return 0, err
	}
	now, err := pinClock(ctx, tx)
	if err != nil || now.Before(t.at) || !now.Before(t.grant.Until) ||
		t.id != "" && !t.before.Flow.CanEnterPIN(now, reg.Owner, id) {
		return 0, identity.Unavailable
	}
	fields, err := pinOutcome(m.Reply, t.control.Next(), now)
	if err != nil {
		return 0, err
	}
	t.encoded, err = json.Marshal(fields)
	if err != nil {
		return 0, identity.Unavailable
	}
	n, err := t.control.Finish(ctx, tx, fields)
	if err != nil || n != 1 {
		return 0, identity.Unavailable
	}
	t.outcome = copyPINResult(m.Reply)
	t.after = Snapshot{Registry: reg, Flow: flow}
	t.recipients = len(alerts) + len(notices)
	t.saved = true
	r.turn = t
	return 1, nil
}

func (r *SQLPINRows) RequirePIN(ctx context.Context, tx *sql.Tx, key string, in Input, out Result) (bool, error) {
	if r == nil || r.turn == nil {
		return false, identity.Unavailable
	}
	t := r.turn
	r.turn = nil
	g := t.grant
	if !t.saved || t.control == nil || tx != t.tx || key != g.Operation || in != t.input || !reflect.DeepEqual(t.outcome, out) {
		return false, identity.Denied
	}
	if err := g.Check(ctx, tx); err != nil {
		return false, err
	}
	if err := g.CheckControlReceipt(ctx, tx, t.control.Next()-1); err != nil {
		return false, err
	}
	reg, n, err := t.vault.Load(ctx, tx, in.Scope)
	if err != nil || n != t.registryVersion || !reflect.DeepEqual(reg, t.after.Registry) {
		return false, identity.Stale
	}
	if t.id != "" {
		flow, v, err := t.flows.Load(ctx, tx, t.id)
		if err != nil || flow != t.after.Flow || v != t.revision {
			return false, identity.Stale
		}
	}
	id := in.Scope.Device
	d := reg.Machines[id]
	const q = `SELECT (SELECT count(*) FROM authority.pin_delivery p WHERE p.environment=e.environment AND p.event_id=e.event_id)
 FROM authority.entry_claim a JOIN authority.pin_event e ON e.environment=a.environment AND e.claim_id=a.claim_id
 WHERE a.environment=$1 AND a.claim_id=$2 AND a.action='unlock' AND a.device=$3 AND a.installation=$4
 AND a.binding=$5 AND a.finalized_at IS NOT NULL AND NOT a.denied AND a.reply=$6 AND e.event_id=$7
 AND a.admitted_tx=pg_current_xact_id() AND a.finalized_at<=clock_timestamp()
 AND a.until_at=$8 AND a.until_at>clock_timestamp() FOR SHARE OF a,e`
	var count int
	if tx.QueryRowContext(ctx, q, g.Environment, g.ClaimID, id, g.Installation, g.Binding, t.encoded, t.event,
		g.Until.UTC().Truncate(time.Microsecond)).Scan(&count) != nil ||
		count != t.recipients {
		return false, identity.Stale
	}
	if d.Revoked && !t.before.Registry.Machines[id].Revoked ||
		!pinDenialReceipt(ctx, tx, g, in, d, out, t.at, t.registryVersion) {
		return false, identity.Stale
	}
	if out.Status == access.Restart {
		// Recheck recognition after finalizing the signed result. No
		// current ticket is available to verify a first observation.
		const bound = `SELECT 1 FROM authority.known_installation k
 JOIN authority.entry_claim c ON c.environment=k.environment AND c.device=k.device_id AND c.installation=k.installation
 JOIN authority.spent_pin p ON p.environment=c.environment AND p.claim_id=c.claim_id
 WHERE k.environment=$1 AND k.account_id=$2 AND k.generation=$3 AND k.device_id=$4 AND k.installation=$5
 AND c.claim_id=$6 AND c.binding=$7 AND c.action='unlock' AND c.admitted_tx=pg_current_xact_id()
 AND c.admitted_at<=p.consumed_at AND p.consumed_at<=c.finalized_at AND c.finalized_at<=clock_timestamp()`
		var one int
		if !reg.EraseSet || d.ID != id || d.Revoked && !t.priorRevocation(d) || d.Remote || d.Info.Platform != in.Info.Platform ||
			tx.QueryRowContext(ctx, bound, g.Environment, in.Scope.Account, in.Scope.Generation, id, g.Installation, g.ClaimID, g.Binding).Scan(&one) != nil || one != 1 {
			return false, identity.Stale
		}
	}
	if t.id != "" && !t.priorUntil.IsZero() && !t.loginVerified() &&
		(!t.before.Flow.MatchesPINClass("qr", in.Info.Platform) || g.Until.After(t.priorUntil) || identity.RequireControlDeadline(ctx, tx) != nil) {
		return false, identity.Denied
	}
	now, err := pinResultClock(ctx, tx, t.vault, reg, in, out, t.loginVerified(), &t.priorUntil, time.Time{})
	if err != nil || now.Before(t.at) || !now.Before(g.Until) ||
		!t.priorUntil.IsZero() && !t.loginVerified() && !now.Before(t.priorUntil) ||
		t.id != "" && !t.before.Flow.CanEnterPIN(now, reg.Owner, id) ||
		out.Status == access.Open && !reg.Authorize(out.Ticket, now) ||
		out.Status == access.Timed && now.UnixMilli() >= out.Until.UnixMilli() || ctx.Err() != nil {
		return false, identity.Denied
	}
	return true, nil
}

// Check both the original classified failure and a blocked gate. A
// penalty-producing failure spends a proof and records an application.
// A blocked gate does neither, even when both replies are "timed".
func pinDenialReceipt(ctx context.Context, tx *sql.Tx, g identity.EntryGrant, in Input, d devices.Device, r Result, at time.Time, version uint64) bool {
	if r.Status == access.Open || r.Status == access.Restart && !d.Revoked {
		return !d.Revoked
	}
	s := in.Scope
	if !pinDecisionAt(at, d) || d.Unlocked || d.ID != s.Device || d.Info.Platform != in.Info.Platform ||
		!d.Attempts.For(s) || r.Ticket != (devices.Ticket{}) || !r.Until.Equal(d.Attempts.Until) || g.Device != s.Device ||
		g.Operation != in.Operation || g.Action != "unlock" || g.Check(ctx, tx) != nil {
		return false
	}
	if d.Revoked {
		if in.Current != (devices.Ticket{}) || in.NewSession == "" || in.NewSession == d.Session {
			return false
		}
		if _, err := devices.PINProjectionDeadline(ctx, tx, g.Environment, s, d); err != nil {
			return false
		}
	}
	// These append-only rows also bind mobile readback to the original
	// successor version even if another device has since changed the registry.
	const q = `SELECT p.claim_id IS NOT NULL,f.claim_id IS NOT NULL FROM authority.entry_claim c
 JOIN authority.known_installation k ON k.environment=c.environment AND k.device_id=c.device AND k.installation=c.installation
 LEFT JOIN authority.spent_pin p ON p.environment=c.environment AND p.claim_id=c.claim_id
 LEFT JOIN authority.applied_pin_failure f ON f.environment=c.environment AND f.claim_id=c.claim_id
 WHERE c.environment=$1 AND c.claim_id=$2 AND c.device=$3 AND c.installation=$4 AND c.binding=$5
 AND c.action='unlock' AND NOT c.denied AND c.admitted_at<=$6 AND c.finalized_at>=$6 AND c.finalized_at<=clock_timestamp()
 AND c.finalized_at<c.until_at AND c.until_at>clock_timestamp() AND c.until_at=$12
 AND (p.claim_id IS NULL OR (p.consumed_at>=$6 AND p.consumed_at<=c.finalized_at))
 AND k.account_id=$7 AND k.generation=$8
 AND (f.claim_id IS NULL OR (f.account_id=$7 AND f.generation=$8 AND f.pin_epoch=$9 AND f.device=c.device
 AND f.decided_at=$6 AND f.target_version=$10 AND f.failures=$11))
 AND ($13::boolean OR NOT EXISTS(SELECT FROM authority.device d WHERE d.environment=c.environment
 AND d.account_id=k.account_id AND d.generation=k.generation AND d.device_id=c.device))`
	var spent, applied bool
	if tx.QueryRowContext(ctx, q, g.Environment, g.ClaimID, s.Device, g.Installation, g.Binding, at,
		s.Account, s.Generation, s.PinEpoch, version, d.Attempts.Failures, g.Until.UTC().Truncate(time.Microsecond),
		d.Revoked || d.Session != "").Scan(&spent, &applied) != nil || ctx.Err() != nil {
		return false
	}
	if r.Status == access.Restart {
		return spent && !applied && !d.Remote && !at.Before(d.Attempts.Until) && r.Restart != nil &&
			*r.Restart == (access.Request{Scope: s, Operation: in.Operation})
	}
	if r.Restart != nil || spent != applied {
		return false
	}
	if d.Remote {
		return !spent && r.Status == access.RemoteLocked
	}
	if !spent {
		return r.Status == access.Timed && at.Before(r.Until)
	}
	if d.Attempts.Failures == 0 || d.Revoked && (!d.PendingRetry() || d.Attempts.RevokedFailureAt != at.UnixMicro()) {
		return false
	}
	// Recompute the penalty from the authenticated clock and count.
	prior := d.Attempts
	prior.Failures--
	prior.Until = time.Time{}
	failed := (access.State{Scope: s, Attempts: prior}).FailedDecision(at)
	if failed.Status != access.Wrong || failed.Attempts != d.Attempts {
		return false
	}
	if r.Until.IsZero() {
		return r.Status == access.Wrong
	}
	return r.Status == access.Timed && at.Before(r.Until)
}

// Call only after authenticating the grant, registry, flow and exact result.
// Old mobile receipts predate the sealed history deadline. Their validity was
// capped at that session's expiry and must still fit entirely inside it.
func pinResultClock(ctx context.Context, tx *sql.Tx, v devices.RegistryVault, reg devices.Registry, in Input, out Result, verifiedLogin bool, prior *time.Time, legacyEnd time.Time) (time.Time, error) {
	d := reg.Machines[in.Scope.Device]
	if verifiedLogin && historicalPINDenial(in, d, out) {
		until, err := devices.PINProjectionDeadline(ctx, tx, v.Environment, in.Scope, d)
		if err != nil || prior != nil && !until.Equal(*prior) || prior == nil && (legacyEnd.IsZero() || until.Before(legacyEnd)) {
			return time.Time{}, identity.Stale
		}
	} else if d.Session != "" && !d.Revoked {
		ticket := devices.Ticket{Scope: in.Scope, Epoch: d.Epoch, Session: d.Session}
		return v.CheckTicket(ctx, tx, reg, ticket)
	}
	return pinClock(ctx, tx)
}
