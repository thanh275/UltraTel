package control

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"reflect"
	"slices"
	"strconv"
	"time"

	"ultratel.local/chat/internal/access"
	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
	"ultratel.local/chat/internal/identity"
	"ultratel.local/chat/internal/notify"
)

// Both time and exact receipt coverage must survive the outer commit.
func requireMobileCommit(ctx context.Context, tx *sql.Tx) error {
	if identity.RequireMobileDeadline(ctx, tx, "authority.mobile_access") != nil {
		return identity.Unavailable
	}
	const q = `SELECT current_setting('session_replication_role')='origin' AND
 EXISTS(SELECT FROM pg_catalog.pg_trigger WHERE tgrelid='authority.mobile_access'::regclass
 AND tgname='mobile_access_complete' AND tgfoid='authority.mobile_access_complete()'::regprocedure
 AND tgdeferrable AND tginitdeferred AND tgtype=5 AND tgenabled IN ('O','A'))
 AND EXISTS(SELECT FROM pg_catalog.pg_trigger WHERE tgrelid='authority.mobile_access'::regclass
 AND tgname='mobile_access_append_only' AND tgfoid='d1.no_edit()'::regprocedure
 AND tgtype=58 AND tgenabled IN ('O','A'))`
	var ok bool
	if tx.QueryRowContext(ctx, q).Scan(&ok) != nil || !ok || ctx.Err() != nil {
		return identity.Unavailable
	}
	if _, err := tx.ExecContext(ctx, `SET CONSTRAINTS authority.mobile_access_complete DEFERRED`); err != nil || ctx.Err() != nil {
		return identity.Unavailable
	}
	return nil
}

// SQLMobileProvider is issued by admission for a single exact operation.
// Revision identifies the accepted mail flow. ControlRevision is the
// independently signed previous installation counter. Binding.Input.NewSession
// comes from the protected issuer. Read-only reconciliation can
// omit that field and recover it only from the durable, encrypted receipt.
type SQLMobileProvider struct {
	Grant           identity.EntryGrant
	Binding         MobileBinding
	VerifyClaim     string
	Revision        uint64
	ControlRevision uint64
	Vault           devices.RegistryVault
	Flows           identity.FlowVault
	Journal         PINJournal
	Fence           func(context.Context, MobileBinding) (func(), error)
	Acquire         func(context.Context, *sql.Tx, Input) (access.Verifier, DeviceRecognition, error)
	Apply           func(context.Context, *sql.Tx, Input, Mutation) error
	phase           uint32
	delivery        *sqlMobileDelivery
}

type mobileAccessRecord struct {
	Receipt                      MobileReceipt
	Outbox                       []devices.Event
	Event                        string
	FlowVersion, RegistryVersion uint64
	ControlRevision              uint64
	Device                       devices.Device
	PriorRevoked                 bool `json:",omitempty"`
	AdmittedAt, Until            time.Time
	Public                       []byte
	// Authenticated projection preimage, never a receipt authorization.
	HistoricalUntil *time.Time `json:",omitempty"`
}

type mobileLedger struct {
	source                               SQLMobileProvider
	owner                                *sqlMobileDelivery
	db                                   *sql.DB
	tx                                   *sql.Tx
	turn                                 *sqlPINTurn
	deadline                             time.Time
	looked, evaluated, projected, closed bool
}

var _ MobileLedger = (*mobileLedger)(nil)

// Reject a lossy binding before borrowing the one-use verifier. Recovery
// must reproduce every field, including the original protected session.
func durableMobileBinding(b MobileBinding) bool {
	raw, err := json.Marshal(b)
	defer clear(raw)
	var decoded MobileBinding
	return err == nil && len(raw) <= 65536 && json.Unmarshal(raw, &decoded) == nil && decoded == b
}

func (p SQLMobileProvider) bound(b MobileBinding) bool {
	g := p.Grant
	want := p.Binding
	if want.Input.NewSession == "" {
		want.Input.NewSession = b.Input.NewSession
	}
	return b == want && b.key().valid() && g.Environment == "staging" && g.Action == "unlock" && g.Operation == b.Input.Operation && g.Device == b.Input.Scope.Device &&
		g.Installation == b.Installation && g.Environment == p.Vault.Environment && g.Environment == p.Flows.Environment &&
		p.Journal.Environment == g.Environment && g.ClaimID != p.VerifyClaim && pinReference.MatchString(p.VerifyClaim) &&
		p.Revision >= 2 && p.Revision <= 9007199254740991 && p.Fence != nil &&
		p.ControlRevision > 0 && p.ControlRevision < 9007199254740991 && pinReference.MatchString(b.FlowID) &&
		identity.ValidOTPOperation("checkOTP", b.VerifyOperation) && pinReference.MatchString(b.Challenge)
}

func (p SQLMobileProvider) scope(event string) []string {
	g := p.Grant
	return []string{"authority.mobile_access.v2", g.Environment, g.ClaimID, g.Binding, g.Device, g.Installation,
		p.VerifyClaim, p.Binding.FlowID, strconv.FormatUint(p.Revision, 10), strconv.FormatUint(p.ControlRevision, 10), event}
}

// EntryAuthority.Admit durably consumes the unique execute operation before
// issuing a provider. Require that exact record on the primary. The admission
// survives a rollback here. Receipt-only grants cannot create a new attempt.
func (p SQLMobileProvider) admitted(ctx context.Context, tx *sql.Tx) error {
	g := p.Grant
	if err := g.Check(ctx, tx); err != nil {
		return err
	}
	const q = `SELECT 1 FROM authority.lock_entry_nonce($1,NULL,$3) n
 WHERE n.environment=$1 AND n.claim_id=$2 AND n.operation=$3 AND n.action='unlock' AND n.mode='execute'
 AND n.binding=$4 AND n.device=$5 AND n.installation=$6 AND n.valid_until=$7
 AND n.consumed_at<=clock_timestamp() AND n.valid_until>clock_timestamp()
 AND n.revoked_at IS NULL AND NOT pg_is_in_recovery()`
	var one int
	if tx.QueryRowContext(ctx, q, g.Environment, g.ClaimID, g.Operation, g.Binding, g.Device, g.Installation,
		g.Until.UTC().Truncate(time.Microsecond)).Scan(&one) != nil || one != 1 || ctx.Err() != nil {
		return identity.Denied
	}
	return nil
}

func (p SQLMobileProvider) readRecord(ctx context.Context, tx *sql.Tx) (mobileAccessRecord, error) {
	var zero mobileAccessRecord
	g := p.Grant
	if err := p.admitted(ctx, tx); err != nil {
		return zero, err
	}
	if err := g.CheckControlReceipt(ctx, tx, p.ControlRevision); err != nil {
		return zero, err
	}
	// Read the original protected Verify and the exact finalized public reply.
	// A done flow is legitimate after a successful unlock or restart.
	const read = `SELECT a.sealed,e.event_id,a.admitted_at,a.until_at,u.reply,u.finalized_at
 FROM authority.mobile_access a JOIN authority.pin_event e USING(environment,claim_id)
 JOIN authority.entry_claim u USING(environment,claim_id)
 JOIN authority.mobile_handoff h ON h.environment=a.environment AND h.claim_id=a.verify_claim
 JOIN authority.mobile_mail m ON m.environment=h.environment AND m.claim_id=h.claim_id
 WHERE a.environment=$1 AND a.claim_id=$2 AND a.verify_claim=$3 AND a.control_revision=$4
 AND m.flow_id=$5 AND m.flow_version=$6 AND h.admitted_at<=a.admitted_at AND h.until_at>=a.until_at
 AND u.admitted_tx<>pg_current_xact_id()
 AND u.admitted_at<=a.admitted_at AND u.finalized_at>=a.admitted_at AND u.finalized_at<a.until_at
 AND a.until_at<=u.until_at AND a.until_at>clock_timestamp() FOR SHARE OF u`
	var sealed, public []byte
	var event string
	var at, end, final time.Time
	if tx.QueryRowContext(ctx, read, g.Environment, g.ClaimID, p.VerifyClaim, p.ControlRevision+1,
		p.Binding.FlowID, p.Revision).Scan(&sealed, &event, &at, &end, &public, &final) != nil ||
		!pinEventID.MatchString(event) || p.Flows.Open == nil || len(sealed) == 0 || len(sealed) > 131072 ||
		len(public) == 0 || len(public) > 2048 || ctx.Err() != nil {
		return zero, identity.Stale
	}
	aad, err := json.Marshal(p.scope(event))
	if err != nil {
		return zero, identity.Unavailable
	}
	input := bytes.Clone(sealed)
	defer clear(input)
	raw, err := p.Flows.Open(ctx, aad, input)
	defer clear(raw)
	var rec mobileAccessRecord
	if err != nil || len(raw) == 0 || len(raw) > 65536 || bytes.Equal(raw, sealed) || json.Unmarshal(raw, &rec) != nil || ctx.Err() != nil {
		return zero, identity.Unavailable
	}
	canonical, err := json.Marshal(rec)
	defer clear(canonical)
	b, reply := rec.Receipt.Binding, rec.Receipt.Reply
	version := p.Revision
	if reply.Status == access.Open || reply.Status == access.Restart {
		version++
	}
	if err != nil || !bytes.Equal(canonical, raw) || !p.bound(b) || !mailResult(reply, b.Input) ||
		rec.Event != event || rec.RegistryVersion == 0 || rec.FlowVersion != version || version > 9007199254740991 ||
		rec.ControlRevision != p.ControlRevision+1 || !bytes.Equal(public, rec.Public) || len(rec.Outbox) > 1 ||
		rec.PriorRevoked != (reply.Status == access.Restart && rec.Device.Revoked) ||
		rec.HistoricalUntil != nil && (rec.HistoricalUntil.IsZero() || !historicalPINDenial(b.Input, rec.Device, reply)) ||
		!rec.AdmittedAt.Equal(at) || !rec.Until.Equal(end) {
		return zero, identity.Stale
	}
	// Never trust the metadata join as proof of successful verification.
	// Re-open both sealed records under the same primary transaction.
	pin, until, err := p.Flows.AcceptedMailPIN(ctx, tx, p.VerifyClaim, b.FlowID, p.Revision)
	if err != nil || until.Before(end) {
		return zero, identity.Stale
	}
	current, currentVersion, err := p.Flows.Load(ctx, tx, b.FlowID)
	consumed := reply.Status == access.Open || reply.Status == access.Restart
	if err != nil || currentVersion != version || !pin.MatchesReceipt(at, current, consumed, b.Owner,
		b.Input.Info.Platform, g.Device, b.FlowID, b.Challenge, b.VerifyOperation, b.Installation, b.Lifetime) {
		return zero, identity.Stale
	}
	var stamp struct {
		ServerTime int64 `json:"server_time"`
	}
	if json.Unmarshal(public, &stamp) != nil || stamp.ServerTime < at.UnixMilli() || stamp.ServerTime > final.UnixMilli() {
		return zero, identity.Stale
	}
	fields, err := pinOutcome(reply, rec.ControlRevision, time.UnixMilli(stamp.ServerTime))
	if err != nil {
		return zero, identity.Stale
	}
	image, err := json.Marshal(fields)
	if err != nil || !bytes.Equal(image, public) || ctx.Err() != nil {
		return zero, identity.Stale
	}
	return rec, nil
}

// committed rechecks the receipt against the current installation and device.
// Other devices may have advanced the registry since this operation.
func (p SQLMobileProvider) committed(ctx context.Context, tx *sql.Tx) (mobileAccessRecord, Snapshot, time.Time, error) {
	var zero mobileAccessRecord
	var empty Snapshot
	var none time.Time
	rec, err := p.readRecord(ctx, tx)
	if err != nil {
		return zero, empty, none, err
	}
	b, reply := rec.Receipt.Binding, rec.Receipt.Reply
	s := b.Input.Scope
	reg, v, err := p.Vault.Load(ctx, tx, s)
	if err != nil || v < rec.RegistryVersion || reg.Owner != b.Owner || reg.Scope(s.Device) != s ||
		reg.Machines[s.Device] != rec.Device ||
		!pinDenialReceipt(ctx, tx, p.Grant, b.Input, rec.Device, reply, rec.AdmittedAt, rec.RegistryVersion) {
		return zero, empty, none, identity.Stale
	}
	flow, n, err := p.Flows.Load(ctx, tx, b.FlowID)
	if err != nil || n != rec.FlowVersion || !flow.MatchesDevice(s.Device, b.Input.Info.Platform) {
		return zero, empty, none, identity.Stale
	}
	if err = p.Grant.Check(ctx, tx); err != nil {
		return zero, empty, none, err
	}
	now, err := pinResultClock(ctx, tx, p.Vault, reg, b.Input, reply, b.Input.Info.Platform == "IP" || b.Input.Info.Platform == "AN", rec.HistoricalUntil, rec.Until)
	if err != nil || now.Before(rec.AdmittedAt) || !now.Before(rec.Until) || ctx.Err() != nil {
		return zero, empty, none, identity.Expired
	}
	if reply.Status == access.Restart {
		// readRecord has authenticated both mail records, the consumed
		// flow and the complete sealed device image. An existing revoked
		// session is historical data and cannot be used as a ticket.
		gate := reg.State(s.Device)
		if rec.PriorRevoked {
			if rec.Device.Unlocked || !rec.Device.Revoked || b.Input.Current != (devices.Ticket{}) ||
				b.Input.NewSession == "" || b.Input.NewSession == rec.Device.Session {
				return zero, empty, none, identity.Denied
			}
			gate.Revoked = false
		}
		if !gate.EraseSet || rec.Device.ID != s.Device || rec.Device.Info.Platform != b.Input.Info.Platform ||
			gate.Block(rec.AdmittedAt) != access.Open || gate.Block(now) != access.Open || !reply.Until.Equal(gate.Attempts.Until) {
			return zero, empty, none, identity.Denied
		}
	}
	consumed := reply.Status == access.Open || reply.Status == access.Restart
	if consumed && flow.Step() != identity.Done || !consumed && !flow.CanEnterPIN(now, b.Owner, s.Device) ||
		reply.Status == access.Open && !reg.Authorize(reply.Ticket, now) ||
		reply.Status == access.Timed && (now.UnixMilli() >= reply.Until.UnixMilli() || !rec.Device.Attempts.Until.Equal(reply.Until)) ||
		reply.Status == access.RemoteLocked && !rec.Device.Remote {
		return zero, empty, none, identity.Denied
	}
	return rec, Snapshot{Registry: reg, Flow: flow}, now, nil
}

func (l *mobileLedger) transaction(ctx context.Context, b MobileBinding) (*sql.Tx, error) {
	if l == nil || l.closed || !l.owner.live(ctx, l.db, b) || l.source.Binding != b || !l.source.bound(b) {
		return nil, identity.Denied
	}
	if l.tx == nil {
		tx, err := l.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
		if err != nil {
			return nil, identity.Unavailable
		}
		l.tx = tx
	}
	if err := l.source.Grant.Check(ctx, l.tx); err != nil {
		return nil, err
	}
	if !l.owner.live(ctx, l.db, b) || l.closed {
		return nil, identity.Denied
	}
	return l.tx, nil
}

func (l *mobileLedger) Live(ctx context.Context, b MobileBinding) (Snapshot, time.Time, error) {
	var zero Snapshot
	var none time.Time
	tx, err := l.transaction(ctx, b)
	if err != nil {
		return zero, none, err
	}
	p, t := l.source, l.turn
	if t == nil {
		rec, s, now, err := p.committed(ctx, tx)
		if err != nil {
			return zero, none, err
		}
		if rec.Receipt.Binding != b || !l.owner.live(ctx, l.db, b) {
			return zero, none, identity.Stale
		}
		l.deadline = rec.Until
		return s, now, nil
	}
	if t.tx != tx || l.projected || t.proof == nil {
		return zero, none, identity.Denied
	}
	reg, v, err := p.Vault.Load(ctx, tx, b.Input.Scope)
	if err != nil || v != t.registryVersion || !reflect.DeepEqual(reg, t.before.Registry) {
		return zero, none, identity.Stale
	}
	flow, n, err := p.Flows.Load(ctx, tx, b.FlowID)
	if err != nil || n != t.revision || flow != t.before.Flow {
		return zero, none, identity.Stale
	}
	now, err := pinClock(ctx, tx)
	if err != nil || now.Before(t.at) || !now.Before(l.deadline) || !now.Before(p.Grant.Until) ||
		!flow.CanEnterPIN(now, b.Owner, b.Input.Scope.Device) || !l.owner.live(ctx, l.db, b) {
		return zero, none, identity.Expired
	}
	// mailUnit.Once reads again immediately after its absence check. Keep
	// that decision time fixed even when a blocked gate skips classification.
	if l.looked && !l.evaluated {
		if !pinDecisionAt(now, reg.Machines[b.Input.Scope.Device]) {
			return zero, none, identity.Stale
		}
		t.at = now
		t.observePIN()
		l.evaluated = true
	}
	return Snapshot{Registry: reg, Flow: flow}, now, nil
}

func (l *mobileLedger) Lookup(ctx context.Context, b MobileBinding) (MobileReceipt, bool, error) {
	tx, err := l.transaction(ctx, b)
	if err != nil {
		return MobileReceipt{}, false, err
	}
	if t := l.turn; t != nil {
		// Only our own pending claim is an absent receipt. A different,
		// abandoned or finalized attempt can never enter the write path.
		if l.looked || t.tx != tx || t.control == nil || l.projected {
			return MobileReceipt{}, false, identity.Stale
		}
		l.looked = true
		g := t.grant
		const pending = `SELECT 1 FROM authority.entry_claim a JOIN authority.control_revision c
 USING(environment,claim_id,action,device,installation,binding,until_at)
 WHERE a.environment=$1 AND a.claim_id=$2 AND a.action='unlock' AND a.device=$3 AND a.installation=$4
 AND a.binding=$5 AND a.until_at=$6 AND a.admitted_tx=pg_current_xact_id()
 AND a.admitted_at<=clock_timestamp() AND a.until_at>clock_timestamp()
 AND NOT a.denied AND a.finalized_at IS NULL AND a.reply IS NULL
 AND c.reply IS NULL AND c.revision=$7 AND clock_timestamp()<$8::timestamptz FOR UPDATE OF a,c`
		var one int
		if tx.QueryRowContext(ctx, pending, g.Environment, g.ClaimID, g.Device, g.Installation, g.Binding,
			g.Until.UTC().Truncate(time.Microsecond), t.control.Next(), l.deadline).Scan(&one) != nil ||
			one != 1 || !l.owner.live(ctx, l.db, b) {
			return MobileReceipt{}, false, identity.Stale
		}
		return MobileReceipt{}, false, nil
	}
	rec, err := l.source.readRecord(ctx, tx)
	if err != nil {
		return MobileReceipt{}, false, err
	}
	if rec.Receipt.Binding != b || !l.owner.live(ctx, l.db, b) {
		return MobileReceipt{}, false, identity.Stale
	}
	return rec.Receipt, true, nil
}

func (l *mobileLedger) ProjectionTx(ctx context.Context, b MobileBinding) (*sql.Tx, error) {
	tx, err := l.transaction(ctx, b)
	if err != nil || l.turn == nil || l.turn.tx != tx || !l.evaluated || l.projected {
		return nil, identity.Denied
	}
	l.projected = true
	return tx, nil
}

func (l *mobileLedger) prepare(ctx context.Context, b MobileBinding) (identity.MailPIN, access.Verifier, error) {
	var zero identity.MailPIN
	tx, err := l.transaction(ctx, b)
	if err != nil {
		return zero, nil, err
	}
	p := l.source
	g := p.Grant
	if l.owner.read || l.turn != nil || p.Acquire == nil || p.Apply == nil || p.Journal.Seal == nil ||
		p.Flows.Open == nil || p.Flows.Seal == nil || p.admitted(ctx, tx) != nil ||
		requireMobileCommit(ctx, tx) != nil {
		return zero, nil, identity.Denied
	}
	in := b.Input
	// Admit's durable nonce is separate. The operation claim, installation
	// successor, projection, proof, journal and both receipts share this tx.
	claimed, err := g.Claim(ctx, tx, in.Operation, "unlock")
	if err != nil {
		return zero, nil, err
	}
	reg, v, err := p.Vault.Load(ctx, tx, in.Scope)
	if err != nil || reg.Owner != b.Owner || reg.Scope(g.Device) != in.Scope {
		return zero, nil, identity.Stale
	}
	for _, d := range reg.Machines {
		if d.Session == in.NewSession {
			return zero, nil, identity.Stale
		}
	}
	f, n, err := p.Flows.Load(ctx, tx, b.FlowID)
	if err != nil || n != p.Revision {
		return zero, nil, identity.Stale
	}
	pin, until, err := p.Flows.AcceptedMailPIN(ctx, tx, p.VerifyClaim, b.FlowID, n)
	if err != nil {
		return zero, nil, err
	}
	control, err := g.LockControlRevision(ctx, tx, p.ControlRevision)
	if err != nil {
		return zero, nil, err
	}
	before, err := pinClock(ctx, tx)
	if err != nil || before.Before(claimed) || !before.Before(g.Until) || !l.owner.live(ctx, l.db, b) ||
		!pin.Matches(before, f, b.Owner, in.Info.Platform, g.Device, b.FlowID, b.Challenge, b.VerifyOperation, b.Installation, b.Lifetime) {
		return zero, nil, identity.Denied
	}
	priorUntil, err := priorPINExpiry(ctx, tx, g.Environment, in, reg)
	if err != nil {
		return zero, nil, err
	}
	proof, binding, err := p.Acquire(ctx, tx, in)
	if err != nil || missingPINValue(proof) || missingPINValue(binding) || !l.owner.live(ctx, l.db, b) {
		return zero, nil, identity.Unavailable
	}
	scope := in.Scope
	scope.Device = ""
	id, known, err := binding.Recognize(scope, in.Operation)
	d, exists := reg.Machines[g.Device]
	if err != nil || id != g.Device || known != exists || exists && (d.ID != id || d.Revision == 0) {
		return zero, nil, identity.Stale
	}
	event, err := c.NewEventID()
	if err != nil || g.Check(ctx, tx) != nil {
		return zero, nil, identity.Unavailable
	}
	now, err := pinClock(ctx, tx)
	if err != nil || now.Before(before) || !now.Before(g.Until) || !pin.Matches(now, f, b.Owner, in.Info.Platform, g.Device, b.FlowID, b.Challenge, b.VerifyOperation, b.Installation, b.Lifetime) {
		return zero, nil, identity.Denied
	}
	classified := &classifiedPIN{scope: in.Scope, operation: in.Operation, authority: proof}
	l.turn = &sqlPINTurn{tx: tx, grant: g, control: control, vault: p.Vault, flows: p.Flows, journal: p.Journal, apply: p.Apply, id: b.FlowID, event: event,
		input: in, before: Snapshot{Registry: reg, Flow: f}, at: now, priorUntil: priorUntil, revision: n, registryVersion: v, proof: classified, verifiedMail: true}
	l.deadline = until
	return pin, mobileProof{ledger: l, proof: classified}, nil
}

// A borrowed verifier is usable only within mailUnit.Once's authenticated
// decision. Losing the fence must also invalidate a retained interface.
type mobileProof struct {
	ledger *mobileLedger
	proof  *classifiedPIN
}

func (p mobileProof) ClassifyOnce(scope access.Scope, operation string) (access.Role, error) {
	l := p.ledger
	if l == nil || l.owner == nil || l.closed || !l.evaluated || l.projected || l.turn == nil || l.turn.proof != p.proof ||
		!l.owner.live(l.owner.ctx, l.db, l.source.Binding) {
		return access.Invalid, identity.Denied
	}
	role, err := p.proof.ClassifyOnce(scope, operation)
	if err != nil || l.closed || !l.owner.live(l.owner.ctx, l.db, l.source.Binding) {
		return access.Invalid, identity.Denied
	}
	return role, nil
}

func retireMobileProof(t *sqlPINTurn) {
	if t != nil && t.proof != nil {
		t.proof.used.Store(true)
		t.proof.authority = nil
	}
}

func (l *mobileLedger) Commit(ctx context.Context, b MobileBinding, m Mutation) error {
	if l == nil || l.closed || !l.projected || !l.evaluated || l.turn == nil || l.tx == nil || l.turn.tx != l.tx ||
		l.source.Binding != b || !l.owner.live(ctx, l.db, b) || m.Next.Registry.Machines == nil || !mailResult(m.Reply, b.Input) {
		return identity.Denied
	}
	t, tx := l.turn, l.tx
	// A failed CAS or terminal recheck must discard the host projection
	// with the proof and receipt, even before the outer ledger closes.
	defer tx.Rollback()
	defer retireMobileProof(t)
	l.closed = true
	l.turn = nil
	g := t.grant
	m.Next.Registry = m.Next.Registry.Copy()
	m.Reply = copyPINResult(m.Reply)
	m.Outbox = slices.Clone(m.Outbox)
	if !m.AttemptedAt().Equal(t.at) || t.control == nil || t.control.Next() != l.source.ControlRevision+1 || g.Check(ctx, tx) != nil ||
		!l.owner.live(ctx, l.db, b) || len(m.Outbox) > 1 {
		return identity.Denied
	}
	var alerts []notify.PINAlert
	var notices []LoginNotice
	var err error
	if len(m.Outbox) == 1 {
		ev := m.Outbox[0]
		switch ev.Kind {
		case "wrong_pin":
			alerts, err = notify.PlanPINAlerts(m.Next.Registry, t.event, ev)
		case "new_device":
			notices, err = planLoginNotices(m.Next.Registry, t.event, ev)
		default:
			return identity.Denied
		}
		if err != nil {
			return err
		}
	}
	if (m.Reply.Status == access.Open) != (notices != nil) {
		return identity.Stale
	}
	if err = requireMobileCommit(ctx, tx); err != nil {
		return err
	}
	// Host already projected the exact transition. Reuse the ordinary PIN
	// writer for the one-use proof verdict, control CAS and authenticated reply.
	rows := &SQLPINRows{turn: t}
	if n, err := rows.SavePIN(ctx, tx, b.Input.Operation, m, alerts, notices); err != nil || n != 1 {
		return identity.Unavailable
	}
	end := l.deadline.UTC().Truncate(time.Microsecond)
	if until := g.Until.UTC().Truncate(time.Microsecond); until.Before(end) {
		end = until
	}
	if m.Reply.Status == access.Timed {
		if until := time.UnixMilli(m.Reply.Until.UnixMilli()).UTC(); until.Before(end) {
			end = until
		}
	}
	device := t.after.Registry.Machines[g.Device]
	var historicalUntil *time.Time
	if t.loginVerified() && historicalPINDenial(b.Input, device, t.outcome) {
		// Only the live mail handoff, operation and penalty bound this
		// ticketless denial. RequirePIN compares the unchanged old expiry
		// again after sealing the receipt and before the outer commit.
		if t.priorUntil.IsZero() {
			return identity.Stale
		}
		expiry := t.priorUntil
		historicalUntil = &expiry
	} else if device.Session != "" && !device.Revoked {
		expiry, err := devices.PINProjectionDeadline(ctx, tx, g.Environment, b.Input.Scope, device)
		if err != nil {
			return identity.Stale
		}
		if expiry.Before(end) {
			end = expiry
		}
	}
	if !end.After(t.at) || !l.owner.live(ctx, l.db, b) {
		return identity.Expired
	}
	rec := mobileAccessRecord{Receipt: MobileReceipt{b, copyPINResult(t.outcome)}, Outbox: m.Outbox, Event: t.event,
		FlowVersion: t.revision, RegistryVersion: t.registryVersion, ControlRevision: t.control.Next(),
		PriorRevoked: t.outcome.Status == access.Restart && t.priorRevocation(device),
		AdmittedAt:   t.at, Until: end, Device: device, Public: bytes.Clone(t.encoded), HistoricalUntil: historicalUntil}
	protector := PINJournal{Environment: g.Environment, Seal: t.flows.Seal}
	sealed, err := protector.protect(ctx, l.source.scope(t.event), rec)
	if err != nil {
		return err
	}
	const q = `INSERT INTO authority.mobile_access
 (environment,claim_id,verify_claim,control_revision,admitted_at,until_at,sealed,next_flow,next_registry)
 SELECT $1,$2,$3,$4,$5,$6,$7,f.sealed,r.sealed FROM authority.entry_flow f
 JOIN authority.registry r ON r.environment=f.environment
 JOIN authority.entry_claim a ON a.environment=f.environment AND a.claim_id=$2
 WHERE f.environment=$1 AND f.flow_id=$8 AND f.version=$9 AND r.account_id=$10 AND r.generation=$11 AND r.version=$12
 AND a.action='unlock' AND a.admitted_tx=pg_current_xact_id() AND NOT a.denied
 AND a.reply=$13 AND a.finalized_at>=$5::timestamptz AND a.finalized_at<$6::timestamptz
 AND clock_timestamp()<$6::timestamptz`
	if err = pinInsert(ctx, tx, q, g.Environment, g.ClaimID, l.source.VerifyClaim, rec.ControlRevision, t.at, end, sealed,
		b.FlowID, t.revision, b.Owner.ID, b.Owner.Generation, t.registryVersion, t.encoded); err != nil {
		return err
	}
	if ok, err := rows.RequirePIN(ctx, tx, b.Input.Operation, b.Input, m.Reply); err != nil || !ok {
		return identity.Denied
	}
	if err = requireMobileCommit(ctx, tx); err != nil {
		return err
	}
	sample, err := mobileSample(ctx, tx, t.at, end)
	if err != nil || !l.owner.live(ctx, l.db, b) || !sample.live() {
		return identity.Expired
	}
	if tx.Commit() != nil || !sample.live() || !l.owner.live(ctx, l.db, b) {
		// A lost acknowledgement never authorizes another write turn.
		return identity.Unavailable
	}
	l.tx = nil
	l.closed = false
	l.owner.ready.Store(true)
	// Only a fresh primary transaction may read the durable result.
	return nil
}

func (l *mobileLedger) Close() {
	if l != nil {
		l.closed = true
		retireMobileProof(l.turn)
		l.turn = nil
		if l.tx != nil {
			l.tx.Rollback()
			l.tx = nil
		}
	}
}
