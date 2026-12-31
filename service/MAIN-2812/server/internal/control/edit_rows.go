package control

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"math"
	"reflect"
	"sort"
	"sync/atomic"
	"time"

	"ultratel.local/chat/internal/access"
	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
	"ultratel.local/chat/internal/identity"
	"ultratel.local/chat/internal/notify"
	"ultratel.local/chat/internal/profile"
)

// SQLEditRows binds one signed operation to the original unlock-only grant.
// The credential, protected handle, authorization and directory services
// operate synchronously in tx. None can commit or issue a network request.
type SQLEditRows struct {
	Grant                  identity.EntryGrant
	Flows                  identity.FlowVault
	Vault                  devices.RegistryVault
	Request                identity.Request
	Actor                  devices.Ticket
	Expected               identity.Binding
	Target, ProofID        string
	OwnerRevision, Version uint64
	Limits                 identity.Limits
	PIN                    *PINAuthority
	IssueAuthorization     func(context.Context, *sql.Tx, EditRecord, uint64) (string, error)
	Enrollment             func(context.Context, *sql.Tx, EditCommitBinding, EditRecord) (identity.EnrollmentAuthority, error)
	// Directory must atomically check ownership and uniqueness, then move
	// the protected alias. Phone resolves the old and new opaque refs locally.
	People        profile.DirectoryVault
	Phone         func(context.Context, *sql.Tx, identity.Owner) (string, error)
	Directory     func(context.Context, *sql.Tx, identity.Owner, identity.Owner) (string, error)
	RotateHandles func(context.Context, *sql.Tx, devices.Registry, devices.Registry) error
	used          atomic.Bool
	turn          *editTurn
}

var _ EditRows = (*SQLEditRows)(nil)
var _ EditChallengeRows = (*SQLEditRows)(nil)
var _ EditCommitRows = (*SQLEditRows)(nil)

// Keep the original independent counters through every resend and proof.
// Neither the D1 account nor the registry version is the owner revision.
type editFence struct {
	OriginClaim                                   string
	Policy, Control, DeviceRevision, DeviceEpoch  uint64
	AccountVersion, AccountEpoch, RegistryVersion uint64
	DeviceUntil                                   time.Time
}

// Flow.Check erases the OTP on success. Keep the exact reservation with
// its sealed binding even after that transition. Retry is a cooldown only.
type editWindow struct {
	Issued, Expires, Retry time.Time
}

func (w editWindow) valid(until time.Time) bool {
	for _, at := range [...]time.Time{w.Issued, w.Expires, w.Retry} {
		if at.IsZero() || at != at.UTC().Truncate(time.Microsecond) {
			return false
		}
	}
	return w.Issued.Before(w.Expires) && !w.Expires.After(until) &&
		!w.Expires.After(w.Issued.Add(10*time.Minute)) && w.Issued.Before(w.Retry)
}

type editMetadata struct {
	Window  editWindow
	Grant   identity.Grant
	Binding identity.Binding
	ProofID string
	Fence   editFence
	Command string
}
type editTurn struct {
	pinProof                    access.Verifier
	pinContext                  context.Context
	tx                          *sql.Tx
	grant                       identity.EntryGrant
	flows                       identity.FlowVault
	vault                       devices.RegistryVault
	request                     identity.Request
	actor                       devices.Ticket
	expected                    identity.Binding
	limits                      identity.Limits
	target, proofID             string
	before                      devices.Registry
	fence                       editFence
	record                      EditRecord
	version                     uint64
	at, deadline, last, started time.Time
	window                      editWindow
	accountRow                  string // transaction-local tuple returned by our account CAS
	identitySaved               bool
	registryRow                 string // tuple captured after the authenticated registry CAS
	phoneIndex, previousClaim   string
	finished                    bool
	issuePermit                 func(context.Context, *sql.Tx, EditRecord, uint64) (string, error)
	enrollment                  func(context.Context, *sql.Tx, EditCommitBinding, EditRecord) (identity.EnrollmentAuthority, error)
	directory                   func(context.Context, *sql.Tx, identity.Owner, identity.Owner) (string, error)
	rotateHandles               func(context.Context, *sql.Tx, devices.Registry, devices.Registry) error
	people                      profile.DirectoryVault
	phone                       func(context.Context, *sql.Tx, identity.Owner) (string, error)
	unlocked, consumed          bool
	write                       *EditChallengeWrite
	commit                      EditCommitBinding
	rotation                    *editRotation
}

func (t *editTurn) aad(v uint64, stage, claim string) []byte {
	b, _ := json.Marshal([]any{"authority.edit_grant.v4", t.grant.Environment, t.request.FlowID, v, stage, claim, t.grant.Installation})
	return b
}

// Load and CheckTicket hold the registry and machine locks before the
// installation lookup, in the same order as unlock and refreshLocked.
func (t *editTurn) heads(ctx context.Context) (uint64, uint64, error) {
	g := t.grant
	const q = `SELECT n.policy_revision,authority.edit_control_head($1,$4,$5)
 FROM authority.edit_admission($1,$2,$3) n
 JOIN authority.entry_claim a ON a.environment=$1 AND a.claim_id=$2
 WHERE n.device=$4 AND n.installation=$5 AND a.action=$6 AND a.binding=$7
 AND a.admitted_tx=pg_current_xact_id() AND a.until_at=$8`
	var policy, control uint64
	if t.tx.QueryRowContext(ctx, q, g.Environment, g.ClaimID, g.Operation, g.Device, g.Installation, g.Action, g.Binding, g.Until).
		Scan(&policy, &control) != nil || policy == 0 || control == 0 || ctx.Err() != nil {
		return 0, 0, identity.Denied
	}
	return policy, control, nil
}

func (t *editTurn) checkHeads(ctx context.Context) error {
	policy, control, err := t.heads(ctx)
	if err != nil || policy != t.fence.Policy || control != t.fence.Control {
		return identity.Stale
	}
	return nil
}

func (t *editTurn) active(ctx context.Context, tx *sql.Tx, key string) (time.Time, error) {
	if t == nil || t.tx != tx || tx == nil || key != t.grant.Operation || missingEditValue(ctx) || ctx.Err() != nil {
		return time.Time{}, identity.Denied
	}
	run, ok := ctx.Value(editRunKey{}).(*editRun)
	if !ok || run == nil || run.turn != t || t.finished || (!t.at.IsZero() && !t.timely()) || t.grant.Check(ctx, tx) != nil {
		return time.Time{}, identity.Denied
	}
	if err := t.checkHeads(ctx); err != nil {
		return time.Time{}, err
	}
	at, err := t.vault.CheckTicket(ctx, tx, t.before, t.actor)
	if err != nil || !t.observe(at) || !t.before.Authorize(t.actor, at) || ctx.Err() != nil {
		return time.Time{}, identity.Expired
	}
	if err := t.fresh(ctx); err != nil {
		return time.Time{}, err
	}
	return t.last, nil
}

// Never move the SQL clock backwards across a lock or provider call.
func (t *editTurn) observe(at time.Time) bool {
	if at.IsZero() || at != at.UTC().Truncate(time.Microsecond) || at.Before(t.last) ||
		at.Before(t.window.Issued) || !at.Before(t.deadline) {
		return false
	}
	t.last = at
	return true
}

// Row locks exclude other writers, but a callback shares this transaction.
// Check the original versions until each specific CAS succeeds. The account
// tuple is only compared under this transaction's lock, never across requests.
// A rotation intentionally locks the old ticket, so do not reopen it here.
func (t *editTurn) fresh(ctx context.Context) error {
	account, registry := t.fence.AccountVersion, t.fence.RegistryVersion
	if t.accountRow != "" {
		account++
	}
	if t.identitySaved {
		registry++
	}
	const q = `SELECT clock_timestamp() FROM d1.accounts a JOIN authority.registry r
 ON r.account_id=a.id AND r.generation=a.generation AND r.environment=$1
 WHERE a.id=$2 AND a.generation=$3 AND a.status='active' AND a.epoch=$4
 AND a.version=$5 AND a.phone_index=$6 AND r.version=$7
 AND (a.xmin=pg_current_xact_id()::xid)=($8::text<>'') AND ($8='' OR a.ctid::text=$8)
 AND (r.xmin=pg_current_xact_id()::xid)=$9
 AND ($9=($10::text<>'')) AND (NOT $9 OR r.ctid::text=$10)`
	var at time.Time
	o := t.before.Owner
	if ctx.Err() != nil {
		return identity.Unavailable
	}
	err := t.tx.QueryRowContext(ctx, q, t.grant.Environment, o.ID, o.Generation, t.fence.AccountEpoch,
		account, t.phoneIndex, registry, t.accountRow, t.identitySaved, t.registryRow).Scan(&at)
	if err == sql.ErrNoRows {
		return identity.Stale
	}
	if err != nil || ctx.Err() != nil {
		return identity.Unavailable
	}
	if !t.observe(at.UTC()) || !t.at.IsZero() && !t.timely() {
		return identity.Expired
	}
	return nil
}

func (t *editTurn) timely() bool {
	now := time.Now()
	return now.Before(t.deadline) && t.at.Add(now.Sub(t.started)).Before(t.deadline)
}

func (t *editTurn) issued(d identity.Dispatch) error {
	w := editWindow{t.at, d.Expires, d.Retry}
	if !w.valid(t.request.Until) || d.Scope != t.expected {
		return identity.Denied
	}
	t.window = w
	// Only the issuance reply is bounded by its public millisecond field.
	t.tighten(time.UnixMilli(w.Expires.UnixMilli()))
	return nil
}

func (t *editTurn) tighten(at time.Time) {
	if at.Before(t.deadline) {
		t.deadline = at.UTC().Truncate(time.Microsecond)
	}
}

func (r *SQLEditRows) lock(ctx context.Context, tx *sql.Tx, key, action string) (*editTurn, error) {
	if r == nil || !r.used.CompareAndSwap(false, true) {
		return nil, identity.Unavailable
	}
	if missingEditValue(ctx) || ctx.Err() != nil || tx == nil {
		return nil, identity.Unavailable
	}
	run, ok := ctx.Value(editRunKey{}).(*editRun)
	if !ok || run == nil || run.turn != nil {
		return nil, identity.Unavailable
	}
	g, req, a, b := r.Grant, r.Request, r.Actor, r.Expected
	req.Until = req.Until.UTC()
	revision := r.OwnerRevision
	t := &editTurn{tx: tx, grant: g, flows: r.Flows, vault: r.Vault, request: req, actor: a, expected: b, limits: r.Limits,
		target: r.Target, proofID: r.ProofID, version: r.Version, deadline: req.Until, issuePermit: r.IssueAuthorization,
		enrollment: r.Enrollment, directory: r.Directory, rotateHandles: r.RotateHandles, phone: r.Phone, people: r.People}
	run.rows, run.turn = r, t
	if req.Until.IsZero() || req.Until != req.Until.Truncate(time.Microsecond) ||
		(action != "sendOTP" || !g.FlowUntil.IsZero()) && !g.FlowUntil.Equal(req.Until) ||
		action != "changeIdentity" && !identity.ValidOTPOperation(action, key) ||
		g.Environment != t.flows.Environment || g.Environment != t.vault.Environment || g.Device != a.Scope.Device || g.Device != req.Device ||
		!a.Scope.Valid() || b.Device != g.Device || b.Purpose != req.Purpose || b.FlowID != req.FlowID || !pinReference.MatchString(b.FlowID) ||
		!pinReference.MatchString(b.ChallengeID) || !pinReference.MatchString(b.DestinationRef) || revision == 0 || revision >= 9007199254740991 ||
		action == "changeIdentity" && (!pinReference.MatchString(t.proofID) || t.proofID == key || t.proofID == g.ClaimID || t.proofID == b.ChallengeID) {
		return nil, identity.Denied
	}
	claimed, err := g.Claim(ctx, tx, key, action)
	if err != nil {
		return nil, err
	}
	const account = `SELECT version,epoch,phone_index FROM d1.accounts WHERE id=$1 AND generation=$2 AND status='active'
 AND xmin<>pg_current_xact_id()::xid AND phone_index ~ '^[0-9a-f]{64}$' FOR UPDATE`
	if tx.QueryRowContext(ctx, account, a.Scope.Account, a.Scope.Generation).
		Scan(&t.fence.AccountVersion, &t.fence.AccountEpoch, &t.phoneIndex) != nil ||
		t.fence.AccountVersion == 0 || t.fence.AccountVersion >= math.MaxInt64 || t.fence.AccountEpoch == 0 {
		return nil, identity.Stale
	}
	reg, version, err := t.vault.Load(ctx, tx, a.Scope)
	if err != nil || version == 0 || version >= math.MaxInt64 || reg.Owner.Revision != revision || reg.Machines[g.Device].Info.Platform != req.Platform ||
		req.PhoneRef != "" && req.PhoneRef != reg.Owner.PhoneRef || !reg.Current(a) {
		return nil, identity.Stale
	}
	t.before, t.fence.RegistryVersion = reg, version
	dest, channel := t.target, identity.Mail
	switch req.Purpose {
	case identity.Phone:
		if (!req.Platform.Mobile() && !req.Platform.Desktop()) || dest == reg.Owner.PhoneRef {
			return nil, identity.Denied
		}
		channel = identity.SMS
	case identity.Email:
		if dest == reg.Owner.MailRef {
			return nil, identity.Denied
		}
	case identity.OpenPIN, identity.ErasePIN:
		if t.target != "" {
			return nil, identity.Denied
		}
		dest = reg.Owner.MailRef
	default:
		return nil, identity.Denied
	}
	if b.DestinationRef != dest || b.Channel != channel {
		return nil, identity.Denied
	}
	t.tighten(g.Until)
	if err = g.Check(ctx, tx); err != nil {
		return nil, err
	}
	now, err := t.vault.CheckTicket(ctx, tx, reg, a)
	if err != nil || now.Before(claimed) || !now.Before(t.deadline) || !reg.Authorize(a, now) {
		return nil, identity.Denied
	}
	var until time.Time
	if tx.QueryRowContext(ctx, `SELECT d.valid_until FROM authority.device d JOIN authority.known_installation k
 USING(environment,account_id,generation,device_id) WHERE d.environment=$1 AND d.account_id=$2 AND d.generation=$3
 AND d.device_id=$4 AND d.device_epoch=$5 AND k.installation=$6 AND d.unlocked AND NOT d.revoked AND NOT d.remote_locked
 FOR SHARE OF d`,
		g.Environment, a.Scope.Account, a.Scope.Generation, g.Device, a.Epoch, g.Installation).Scan(&until) != nil {
		return nil, identity.Denied
	}
	t.tighten(until)
	t.last = now
	t.fence.DeviceRevision, t.fence.DeviceEpoch, t.fence.DeviceUntil = reg.Machines[g.Device].Revision, a.Epoch, until.UTC()
	t.fence.Policy, t.fence.Control, err = t.heads(ctx)
	if err != nil {
		return nil, err
	}
	f, n, err := t.flows.Load(ctx, tx, req.FlowID)
	if err != nil || n != t.version {
		return nil, identity.Stale
	}
	if action == "beginEdit" {
		t.fence.OriginClaim = g.ClaimID
		var unused bool
		if n != 0 || t.proofID != "" || tx.QueryRowContext(ctx, `SELECT NOT EXISTS(SELECT FROM otp.challenge WHERE environment=$1 AND flow_id=$2)
 AND NOT EXISTS(SELECT FROM authority.flow_origin WHERE environment=$1 AND flow_id=$2)`, g.Environment, req.FlowID).Scan(&unused) != nil || !unused {
			return nil, identity.Stale
		}
	} else {
		if n == 0 || n >= 9007199254740991 {
			return nil, identity.Stale
		}
		if err = t.load(ctx, f); err != nil {
			return nil, err
		}
	}
	t.started = time.Now()
	t.at, err = t.active(ctx, tx, key)
	if err != nil || t.at.Before(now) || t.at != t.at.UTC().Truncate(time.Microsecond) || ctx.Err() != nil {
		return nil, identity.Denied
	}
	r.turn = t
	return t, nil
}

func (t *editTurn) load(ctx context.Context, f identity.Flow) error {
	g := t.grant
	stage := "challenge"
	if g.Action == "changeIdentity" {
		stage = "authorized"
	}
	var sealed, reply []byte
	var claim, action, challenge, command string
	var denied bool
	// Previous receipts may outlive the admitting request and the first OTP.
	// They must have finalized in a different transaction before this claim.
	const q = `SELECT e.claim_id,e.sealed,p.action,p.reply,p.denied,e.challenge_id,e.origin_claim,e.command
 FROM authority.edit_grant e JOIN authority.entry_claim p USING(environment,claim_id)
 JOIN authority.entry_claim c ON c.environment=e.environment AND c.claim_id=$8
 WHERE e.environment=$1 AND e.flow_id=$2 AND e.version=$3 AND e.stage=$4 AND e.installation=$5
 AND e.device=$6 AND e.flow_until=$7 AND e.account_id=$9 AND e.generation=$10 AND e.owner_revision=$11 AND e.pin_epoch=$12 AND p.installation=e.installation AND p.device=e.device
 AND e.policy_revision=$13 AND e.control_revision=$14 AND e.device_revision=$15 AND e.device_epoch=$16 AND e.device_until=$17
 AND e.account_version=$19 AND e.account_epoch=$20 AND e.registry_version=$21
 AND authority.edit_lineage(e.environment,e.flow_id,c.claim_id,$18)
 AND p.finalized_at BETWEEN p.admitted_at AND c.admitted_at AND p.finalized_at<p.until_at AND p.finalized_at<e.until_at
 AND p.admitted_tx<>pg_current_xact_id() AND c.admitted_tx=pg_current_xact_id() AND c.finalized_at IS NULL
 AND ((p.action IN ('beginEdit','sendOTP') AND p.issue_ref=e.challenge_id AND p.issue_flow=e.flow_id AND NOT p.denied)
 OR (p.action='checkOTP' AND EXISTS(SELECT FROM otp.proof v WHERE v.environment=e.environment
 AND v.operation_id=e.proof_op AND v.challenge_id=e.challenge_id AND v.matched<>p.denied
 AND v.consumed_at BETWEEN p.admitted_at AND p.finalized_at))) FOR UPDATE OF e FOR SHARE OF p,c`
	if t.tx.QueryRowContext(ctx, q, g.Environment, t.request.FlowID, t.version, stage, g.Installation, g.Device, t.request.Until, g.ClaimID,
		t.before.Owner.ID, t.before.Owner.Generation, t.before.Owner.Revision, t.before.Owner.PinEpoch, t.fence.Policy, t.fence.Control,
		t.fence.DeviceRevision, t.fence.DeviceEpoch, t.fence.DeviceUntil, g.Operation,
		t.fence.AccountVersion, t.fence.AccountEpoch, t.fence.RegistryVersion).
		Scan(&claim, &sealed, &action, &reply, &denied, &challenge, &t.fence.OriginClaim, &command) != nil ||
		!pinReference.MatchString(claim) || !pinReference.MatchString(t.fence.OriginClaim) || len(sealed) == 0 || len(sealed) > 131072 ||
		(action == "beginEdit") != (t.version == 1) || ctx.Err() != nil {
		return identity.Stale
	}
	t.previousClaim = claim
	input := bytes.Clone(sealed)
	defer clear(input)
	raw, err := t.flows.Open(ctx, t.aad(t.version, stage, claim), input)
	defer clear(raw)
	var m editMetadata
	if err != nil || len(raw) == 0 || len(raw) > 65536 || bytes.Equal(raw, sealed) || ctx.Err() != nil || json.Unmarshal(raw, &m) != nil {
		return identity.Unavailable
	}
	canonical, err := json.Marshal(m)
	defer clear(canonical)
	if err != nil || !bytes.Equal(canonical, raw) || !m.Window.valid(t.request.Until) || m.Fence != t.fence || m.Command != command ||
		!f.MatchesEdit(m.Grant, t.request, m.Binding) || m.Grant.Owner != t.before.Owner ||
		m.Grant.Session != t.actor.Session || m.Grant.Epoch != t.actor.Epoch || m.Grant.Target != t.target || challenge != m.Binding.ChallengeID {
		return identity.Denied
	}
	var issuedAt, expires, retry time.Time
	var state string
	// Check the original issuance, not just the last attempt receipt.
	const issued = `SELECT k.issued_at,k.expires_at,k.retry_at,k.state FROM otp.challenge k
 JOIN authority.entry_claim a ON a.environment=k.environment AND a.issue_ref=k.challenge_id
 WHERE k.environment=$1 AND k.challenge_id=$2 AND k.flow_id=$3 AND k.device=$4 AND k.destination_ref=$5
 AND k.purpose=$6 AND k.channel=$7 AND a.installation=$8 AND a.device=k.device AND a.issue_flow=k.flow_id
 AND a.issue_target=k.destination_ref AND a.issue_purpose=k.purpose AND a.issue_channel=k.channel
 AND a.issued_at=k.issued_at AND a.issue_expires=k.expires_at AND a.issue_retry=k.retry_at
 AND a.action IN ('beginEdit','sendOTP') AND NOT a.denied AND a.admitted_tx<>pg_current_xact_id()
 AND a.finalized_at>=k.issued_at AND a.finalized_at<k.expires_at AND a.finalized_at<=clock_timestamp()
 AND (k.state<>'ready' OR (k.tag IS NULL)=(k.channel='sms'))`
	// A committed match is terminal in the OTP service. A changeIdentity
	// caller needs only read access to that challenge and its spent proof.
	query := issued + ` FOR UPDATE OF k FOR SHARE OF a`
	if stage == "authorized" {
		query = issued + ` AND k.state='consumed' AND k.tag IS NULL
 AND k.issued_at<=clock_timestamp() AND k.expires_at>clock_timestamp() FOR SHARE OF a`
	}
	b := m.Binding
	if t.tx.QueryRowContext(ctx, query, g.Environment, challenge, b.FlowID, b.Device, b.DestinationRef, b.Purpose, b.Channel, g.Installation).
		Scan(&issuedAt, &expires, &retry, &state) != nil || ctx.Err() != nil ||
		(stage == "authorized") != (state == "consumed") || m.Window != (editWindow{issuedAt.UTC(), expires.UTC(), retry.UTC()}) {
		return identity.Stale
	}
	t.window = m.Window
	// Resend retires the previous reservation even after it expires. Checking
	// and changing identity must both finish inside that same reservation.
	if g.Action != "sendOTP" {
		t.tighten(t.window.Expires)
	}
	var previous map[string]any
	switch action {
	case "beginEdit", "sendOTP":
		previous = map[string]any{"challenge_id": challenge, "expires_at": expires.UnixMilli(), "retry_at": retry.UnixMilli()}
		if action == "beginEdit" {
			previous["flow_id"] = b.FlowID
			previous["next"] = string(b.Channel)
		}
	case "checkOTP":
		if !denied {
			previous = map[string]any{"next": "edit", "revision": int64(t.before.Owner.Revision)}
		}
	default:
		return identity.Denied
	}
	if (stage == "authorized") != (action == "checkOTP" && !denied) {
		return identity.Denied
	}
	if previous != nil {
		expected, err := json.Marshal(previous)
		if err != nil || !bytes.Equal(expected, reply) {
			return identity.Denied
		}
	} else if reply != nil {
		return identity.Denied
	}
	t.record = EditRecord{t.request, m.Grant, m.Binding, f}
	if stage == "authorized" {
		if f.Step() != identity.Edit || !pinReference.MatchString(t.proofID) || m.ProofID != t.proofID || m.Binding != t.expected {
			return identity.Denied
		}
		var one int
		const verify = `SELECT 1 FROM authority.edit_authorization WHERE environment=$1 AND flow_id=$2 AND version=$3
 AND proof_ref=$4 AND issued_by=$5 AND owner_revision=$6 AND account_version=$7 AND consumed_by IS NULL FOR UPDATE`
		if t.tx.QueryRowContext(ctx, verify, g.Environment, t.request.FlowID, t.version, t.proofID, claim,
			t.before.Owner.Revision, t.fence.AccountVersion).Scan(&one) != nil || one != 1 {
			return identity.Stale
		}
		return nil
	}
	if m.ProofID != "" || t.proofID != "" {
		return identity.Denied
	}
	expected := t.expected
	if g.Action == "sendOTP" {
		if expected.ChallengeID == b.ChallengeID {
			return identity.Stale
		}
		expected.ChallengeID = b.ChallengeID
	}
	if expected != b {
		return identity.Denied
	}
	dispatch, err := f.EditDispatch(b, g.Action == "checkOTP")
	if err != nil || !expires.Equal(dispatch.Expires) || !retry.Equal(dispatch.Retry) {
		return identity.Stale
	}
	if g.Action == "checkOTP" && state != "ready" {
		return identity.Stale
	}
	return nil
}

func (t *editTurn) save(ctx context.Context, record EditRecord, stage, proof string) error {
	if !t.window.valid(t.request.Until) || t.deadline.After(t.window.Expires) ||
		!record.Flow.MatchesEdit(record.Grant, record.Request, record.Scope) || record.Request != t.request || record.Scope != t.expected ||
		record.Grant.Owner != t.before.Owner || record.Grant.Target != t.target || record.Grant.Session != t.actor.Session || record.Grant.Epoch != t.actor.Epoch {
		return identity.Denied
	}
	g := t.grant
	var guarded bool
	const guard = `SELECT EXISTS(SELECT FROM pg_catalog.pg_trigger WHERE tgrelid='authority.edit_grant'::regclass AND tgname='edit_commit_deadline'
 AND tgfoid='authority.edit_deadline()'::regprocedure AND tgtype=21 AND tgdeferrable AND tginitdeferred AND tgenabled IN ('O','A'))
 AND EXISTS (SELECT FROM pg_catalog.pg_trigger WHERE tgrelid='authority.entry_flow'::regclass AND tgname='edit_terminal'
 AND tgfoid='authority.edit_terminal()'::regprocedure AND tgtype=17 AND tgenabled IN ('O','A'))
 AND EXISTS (SELECT FROM pg_catalog.pg_trigger WHERE tgrelid='authority.entry_flow'::regclass AND tgname='edit_flow_pair'
 AND tgfoid='authority.edit_pair()'::regprocedure AND tgtype=21 AND tgdeferrable AND tginitdeferred AND tgenabled IN ('O','A'))
 AND EXISTS (SELECT FROM pg_catalog.pg_trigger WHERE tgrelid='authority.entry_claim'::regclass AND tgname='edit_claim_pair'
 AND tgfoid='authority.edit_claim_pair()'::regprocedure AND tgtype=21 AND tgdeferrable AND tginitdeferred AND tgenabled IN ('O','A'))
 AND current_setting('transaction_isolation')='serializable' AND current_setting('session_replication_role')='origin'`
	if t.tx.QueryRowContext(ctx, guard).Scan(&guarded) != nil || !guarded {
		return identity.Unavailable
	}
	if _, err := t.tx.ExecContext(ctx, `SET CONSTRAINTS authority.edit_commit_deadline,authority.edit_flow_pair,authority.edit_claim_pair DEFERRED`); err != nil {
		return identity.Unavailable
	}
	if err := t.fresh(ctx); err != nil {
		return err
	}
	var err error
	if g.Action == "beginEdit" || g.Action == "sendOTP" {
		// t.at is the instant supplied to host.OTPBudget.Reserve via Lock.
		err = t.flows.SaveIssued(ctx, t.tx, t.request.FlowID, t.version, record.Flow, g, t.at)
	} else {
		err = t.flows.Save(ctx, t.tx, t.request.FlowID, t.version, record.Flow)
	}
	if err != nil {
		return err
	}
	fresh, n, err := t.flows.Load(ctx, t.tx, t.request.FlowID)
	if err != nil || n != t.version+1 || fresh != record.Flow {
		return identity.Stale
	}
	raw, err := json.Marshal(editMetadata{Window: t.window, Grant: record.Grant, Binding: record.Scope, ProofID: proof, Fence: t.fence, Command: g.Operation})
	defer clear(raw)
	if err != nil || len(raw) > 65536 {
		return identity.Unavailable
	}
	input := bytes.Clone(raw)
	defer clear(input)
	aad := t.aad(t.version+1, stage, g.ClaimID)
	sealed, err := t.flows.Seal(ctx, aad, input)
	if err != nil || len(sealed) == 0 || len(sealed) > 131072 || bytes.Equal(sealed, raw) || ctx.Err() != nil {
		return identity.Unavailable
	}
	if err := t.fresh(ctx); err != nil {
		return err
	}
	var operation any
	if g.Action == "checkOTP" {
		operation = g.Operation
	}
	args := []any{g.Environment, t.request.FlowID, stage, g.Installation, g.ClaimID, t.deadline, sealed, g.Device, t.request.Until,
		t.expected.ChallengeID, operation, t.before.Owner.ID, t.before.Owner.Generation, t.before.Owner.Revision, t.before.Owner.PinEpoch,
		t.fence.OriginClaim, g.Operation, t.fence.Policy, t.fence.Control, t.fence.DeviceRevision, t.fence.DeviceEpoch, t.fence.DeviceUntil,
		t.window.Issued, t.window.Expires, t.window.Retry, t.fence.AccountVersion, t.fence.AccountEpoch, t.fence.RegistryVersion}
	if t.version == 0 {
		err = pinInsert(ctx, t.tx, `INSERT INTO authority.edit_grant(environment,flow_id,version,stage,installation,claim_id,until_at,sealed,device,
  flow_until,challenge_id,proof_op,account_id,generation,owner_revision,pin_epoch,origin_claim,command,policy_revision,control_revision,
  device_revision,device_epoch,device_until,challenge_issued,challenge_expires,challenge_retry,account_version,account_epoch,registry_version)
  VALUES($1,$2,1,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25,$26,$27,$28)`, args...)
	} else {
		old := "challenge"
		if stage == "committed" {
			old = "authorized"
		}
		err = pinInsert(ctx, t.tx, `UPDATE authority.edit_grant SET version=version+1,stage=$3,claim_id=$5,until_at=$6,sealed=$7,challenge_id=$10,proof_op=$11,command=$17,
 challenge_issued=$23,challenge_expires=$24,challenge_retry=$25,
 account_row=NULLIF($33::text,'')::tid,registry_row=NULLIF($34::text,'')::tid
 WHERE environment=$1 AND flow_id=$2 AND installation=$4 AND device=$8 AND flow_until=$9 AND account_id=$12 AND generation=$13 AND owner_revision=$14 AND pin_epoch=$15
 AND origin_claim=$16 AND policy_revision=$18 AND control_revision=$19 AND device_revision=$20 AND device_epoch=$21 AND device_until=$22
 AND account_version=$26 AND account_epoch=$27 AND registry_version=$28
 AND version=$29 AND stage=$30 AND claim_id=$31 AND challenge_id=$32
 AND (challenge_id<>$10 OR (challenge_issued,challenge_expires,challenge_retry)=($23,$24,$25))
 AND clock_timestamp()<$6`,
			append(args, t.version, old, t.previousClaim, t.record.Scope.ChallengeID, t.accountRow, t.registryRow)...)
	}
	if err != nil {
		return err
	}
	var stored []byte
	if t.tx.QueryRowContext(ctx, `SELECT sealed FROM authority.edit_grant WHERE environment=$1 AND flow_id=$2 AND version=$3 AND stage=$4 AND claim_id=$5
 AND challenge_id=$6 AND challenge_issued=$7 AND challenge_expires=$8 AND challenge_retry=$9 AND until_at=$10
 AND account_version=$11 AND account_epoch=$12 AND registry_version=$13 FOR UPDATE`,
		g.Environment, t.request.FlowID, t.version+1, stage, g.ClaimID, t.expected.ChallengeID, t.window.Issued,
		t.window.Expires, t.window.Retry, t.deadline, t.fence.AccountVersion, t.fence.AccountEpoch, t.fence.RegistryVersion).
		Scan(&stored) != nil || !bytes.Equal(stored, sealed) {
		return identity.Stale
	}
	defer clear(stored)
	check, err := t.flows.Open(ctx, aad, stored)
	defer clear(check)
	if err != nil || !bytes.Equal(check, raw) || ctx.Err() != nil {
		return identity.Stale
	}
	return t.fresh(ctx)
}

func (t *editTurn) finish(ctx context.Context, tx *sql.Tx, reply map[string]any, reg devices.Registry) (time.Time, error) {
	if err := t.fresh(ctx); err != nil {
		return time.Time{}, err
	}
	n, err := t.grant.Finish(ctx, tx, reply, reply == nil)
	if err != nil || n != 1 || ctx.Err() != nil || t.checkHeads(ctx) != nil {
		return time.Time{}, identity.Unavailable
	}
	actor := t.actor
	version := t.fence.RegistryVersion
	if t.grant.Action == "changeIdentity" {
		version++
		actor.Scope = reg.Scope(actor.Scope.Device)
		actor.Epoch = reg.Machines[actor.Scope.Device].Epoch
	}
	current, v, err := t.vault.Load(ctx, tx, actor.Scope)
	if err != nil || v != version || !reflect.DeepEqual(current, reg) {
		return time.Time{}, identity.Stale
	}
	at, err := t.vault.CheckTicket(ctx, tx, current, actor)
	if err != nil || !t.observe(at) || ctx.Err() != nil {
		return time.Time{}, identity.Expired
	}
	if reg.Owner.PinEpoch == t.before.Owner.PinEpoch && !reg.Authorize(actor, at) {
		return time.Time{}, identity.Denied
	}
	if err = t.fresh(ctx); err != nil {
		return time.Time{}, err
	}
	t.finished = true
	return t.last, nil
}

func (r *SQLEditRows) LockEdit(ctx context.Context, tx *sql.Tx, key string) (EditInput, error) {
	var zero EditInput
	if r == nil || r.PIN == nil {
		return zero, identity.Unavailable
	}
	pin := r.PIN
	t, err := r.lock(ctx, tx, key, "beginEdit")
	if err != nil {
		return zero, err
	}
	if pin.Vault.Environment != t.vault.Environment || t.before.State(t.request.Device).Block(t.at) != access.Open {
		return zero, identity.Denied
	}
	func() {
		pin.Grant = t.grant
		defer func() { pin.Grant = identity.EntryGrant{} }()
		t.pinProof, err = pin.Classifier(ctx, tx, t.actor.Scope)
	}()
	t.pinContext = ctx
	if err != nil {
		return zero, err
	}
	begin := &EditBegin{ChallengeID: t.expected.ChallengeID, Limits: t.limits}
	begin.FreshUnlockPIN = func(at time.Time, a devices.Ticket, req identity.Request, target string) (identity.Grant, error) {
		// An escaped closure can retain only the cleared turn after teardown.
		proof, ctx, tx := t.pinProof, t.pinContext, t.tx
		t.pinProof, t.pinContext = nil, nil
		if missingEditValue(proof) || tx == nil || missingEditValue(ctx) || ctx.Err() != nil || at != t.at || a != t.actor || req != t.request || target != t.target || t.unlocked {
			return identity.Grant{}, identity.Denied
		}
		if _, err := t.active(ctx, tx, key); err != nil {
			return identity.Grant{}, err
		}
		role, err := proof.ClassifyOnce(a.Scope, key)
		if err != nil || role != access.UnlockRole {
			return identity.Grant{}, identity.Denied
		}
		if _, err = t.active(ctx, tx, key); err != nil {
			return identity.Grant{}, err
		}
		t.unlocked = true
		return identity.Grant{Owner: t.before.Owner, Device: req.Device, Session: a.Session, Epoch: a.Epoch, Target: target, FlowID: req.FlowID, Purpose: req.Purpose, Until: req.Until}, nil
	}
	return EditInput{Registry: t.before.Copy(), Actor: t.actor, At: t.at, Request: t.request, Target: t.target, Begin: begin}, nil
}

func (r *SQLEditRows) SaveEdit(ctx context.Context, tx *sql.Tx, key string, w EditWrite) (int64, error) {
	if r == nil || r.turn == nil {
		return 0, identity.Unavailable
	}
	t := r.turn
	r.turn = nil
	if !t.unlocked || w.Create == nil || w.Queue == nil || w.Attempt != nil || w.Commit != nil || w.Queue.Scope != t.expected {
		return 0, identity.Denied
	}
	create, queue := *w.Create, *w.Queue
	w.Create, w.Queue = &create, &queue
	if _, err := t.active(ctx, tx, key); err != nil {
		return 0, err
	}
	old, err := identity.BeginEdit(t.at, t.request, w.Create.Grant)
	if err != nil {
		return 0, err
	}
	if err = t.grant.ValidateEditOTP(ctx, tx, t.at, old, w.Create.Flow, t.expected, t.limits, w.Queue, false); err != nil {
		return 0, err
	}
	if err = t.issued(*w.Queue); err != nil {
		return 0, err
	}
	if err = t.save(ctx, *w.Create, "challenge", ""); err != nil {
		return 0, err
	}
	_, err = t.finish(ctx, tx, map[string]any{"flow_id": t.request.FlowID, "challenge_id": t.expected.ChallengeID,
		"next": string(t.expected.Channel), "expires_at": w.Queue.Expires.UnixMilli(), "retry_at": w.Queue.Retry.UnixMilli()}, t.before)
	if err != nil {
		return 0, err
	}
	return 1, nil
}

func (r *SQLEditRows) LockEditChallenge(ctx context.Context, tx *sql.Tx, key string) (EditChallengeInput, error) {
	if r == nil || r.Grant.Action != "sendOTP" && r.Grant.Action != "checkOTP" {
		return EditChallengeInput{}, identity.Denied
	}
	t, err := r.lock(ctx, tx, key, r.Grant.Action)
	if err != nil {
		return EditChallengeInput{}, err
	}
	return EditChallengeInput{Operation: key, Action: t.grant.Action, Registry: t.before.Copy(), Actor: t.actor, At: t.at, Until: t.deadline,
		Request: t.request, Target: t.target, Record: t.record, Binding: t.record.Scope, Expires: t.window.Expires, Version: t.version, Latest: t.version,
		ChallengeID: t.expected.ChallengeID, Limits: t.limits}, nil
}

func (r *SQLEditRows) SaveEditChallenge(ctx context.Context, tx *sql.Tx, key string, w EditChallengeWrite) (int64, error) {
	if r == nil || r.turn == nil {
		return 0, identity.Unavailable
	}
	t := r.turn
	if t.write != nil || w.Version != t.version || w.Record.Request != t.request || w.Record.Grant != t.record.Grant || w.Record.Scope != t.expected ||
		(w.Queue != nil) != (t.grant.Action == "sendOTP") {
		return 0, identity.Denied
	}
	if w.Queue != nil {
		queue := *w.Queue
		w.Queue = &queue
	}
	if _, err := t.active(ctx, tx, key); err != nil {
		return 0, err
	}
	if err := t.grant.ValidateEditOTP(ctx, tx, t.at, t.record.Flow, w.Record.Flow, t.expected, t.limits, w.Queue, w.Authorize); err != nil {
		return 0, err
	}
	stage := "challenge"
	if w.Queue != nil {
		if err := t.issued(*w.Queue); err != nil {
			return 0, err
		}
		// Reserve must have retired the exact predecessor. Any staged proof on
		// that old dispatch becomes a tombstone and cannot follow the new ID.
		const previous = `SELECT state FROM otp.challenge WHERE environment=$1 AND flow_id=$2 AND challenge_id=$3
   AND device=$4 AND state IN ('retired','unknown') AND tag IS NULL FOR UPDATE`
		var state string
		if tx.QueryRowContext(ctx, previous, t.grant.Environment, t.request.FlowID, t.record.Scope.ChallengeID, t.grant.Device).Scan(&state) != nil {
			return 0, identity.Stale
		}
		if _, err := tx.ExecContext(ctx, `UPDATE otp.proof SET consumed_at=clock_timestamp()
    WHERE environment=$1 AND challenge_id=$2 AND consumed_at IS NULL`, t.grant.Environment, t.record.Scope.ChallengeID); err != nil || ctx.Err() != nil {
			return 0, identity.Unavailable
		}
	}
	if w.Authorize {
		if t.issuePermit == nil {
			return 0, identity.Unavailable
		}
		if err := t.fresh(ctx); err != nil {
			return 0, err
		}
		issue := t.issuePermit
		t.issuePermit = nil
		ref, err := issue(ctx, tx, w.Record, t.version+1)
		if err != nil || !pinReference.MatchString(ref) || ref == t.expected.ChallengeID || ref == key || ref == t.grant.ClaimID {
			return 0, identity.Denied
		}
		if _, err = t.active(ctx, tx, key); err != nil {
			return 0, err
		}
		t.proofID = ref
		stage = "authorized"
	}
	if err := t.save(ctx, w.Record, stage, t.proofID); err != nil {
		return 0, err
	}
	t.write = &w
	return 1, nil
}

func (r *SQLEditRows) JournalEditChallenge(ctx context.Context, tx *sql.Tx, key string, w EditChallengeWrite) (time.Time, error) {
	if r == nil || r.turn == nil {
		return time.Time{}, identity.Unavailable
	}
	t := r.turn
	r.turn = nil
	if t.write == nil || !reflect.DeepEqual(w, *t.write) {
		return time.Time{}, identity.Stale
	}
	w = *t.write
	if _, err := t.active(ctx, tx, key); err != nil {
		return time.Time{}, err
	}
	g := t.grant
	var reply map[string]any
	if w.Authorize {
		const q = `INSERT INTO authority.edit_authorization(environment,flow_id,version,proof_ref,owner_revision,issued_by,proof_op,account_version)
  SELECT environment,flow_id,version,$4,owner_revision,claim_id,proof_op,account_version FROM authority.edit_grant
  WHERE environment=$1 AND flow_id=$2 AND version=$3 AND stage='authorized' AND owner_revision=$5 AND claim_id=$6
  AND proof_op=$7 AND until_at=$8 AND clock_timestamp()<until_at AND account_version=$9`
		if err := pinInsert(ctx, tx, q, g.Environment, t.request.FlowID, t.version+1, t.proofID,
			t.before.Owner.Revision, g.ClaimID, g.Operation, t.deadline, t.fence.AccountVersion); err != nil {
			return time.Time{}, err
		}
		reply = map[string]any{"next": "edit", "revision": int64(t.before.Owner.Revision)}
	} else if w.Queue != nil {
		reply = map[string]any{"challenge_id": t.expected.ChallengeID, "expires_at": w.Queue.Expires.UnixMilli(), "retry_at": w.Queue.Retry.UnixMilli()}
	}
	return t.finish(ctx, tx, reply, t.before)
}

func (r *SQLEditRows) LockEditCommit(ctx context.Context, tx *sql.Tx, key string) (EditCommitInput, error) {
	t, err := r.lock(ctx, tx, key, "changeIdentity")
	if err != nil {
		return EditCommitInput{}, err
	}
	t.commit = EditCommitBinding{Operation: key, Action: t.grant.Action, Target: t.target, ProofID: t.proofID, Revision: t.before.Owner.Revision, Request: t.request, Scope: t.expected, Actor: t.actor}
	return EditCommitInput{Binding: t.commit, Registry: t.before.Copy(), Record: t.record, At: t.at}, nil
}

func (r *SQLEditRows) ConsumeEditAuthorization(ctx context.Context, tx *sql.Tx, b EditCommitBinding, record EditRecord) (int64, error) {
	if r == nil || r.turn == nil {
		return 0, identity.Unavailable
	}
	t := r.turn
	if t.consumed || b != t.commit || record != t.record || b.Action != "changeIdentity" {
		return 0, identity.Denied
	}
	if _, err := t.active(ctx, tx, b.Operation); err != nil {
		return 0, err
	}
	const q = `UPDATE authority.edit_authorization SET consumed_by=$6
 WHERE environment=$1 AND flow_id=$2 AND version=$3 AND proof_ref=$4 AND owner_revision=$5 AND consumed_by IS NULL
 AND issued_by=$10 AND issued_by<>$6 AND proof_op<>$11 AND authority.edit_lineage($1,$2,$6,$11)
 AND clock_timestamp()<$12::timestamptz AND account_version=$13
 AND EXISTS(SELECT FROM authority.entry_claim c WHERE c.environment=$1 AND c.claim_id=$6
 AND c.action='changeIdentity' AND c.binding=$7 AND c.installation=$8 AND c.device=$9 AND c.finalized_at IS NULL AND c.admitted_tx=pg_current_xact_id() AND c.until_at>clock_timestamp())`
	g := t.grant
	if err := pinInsert(ctx, tx, q, g.Environment, t.request.FlowID, t.version, b.ProofID, b.Revision, g.ClaimID,
		g.Binding, g.Installation, g.Device, t.previousClaim, g.Operation, t.deadline, t.fence.AccountVersion); err != nil {
		return 0, err
	}
	if err := t.fresh(ctx); err != nil {
		return 0, err
	}
	t.consumed = true
	return 1, nil
}

type editRotation struct {
	turn     *editTurn
	ctx      context.Context
	delegate identity.EnrollmentAuthority
	grant    identity.Grant
	valid    bool
}

func (e *editRotation) ValidatePair(identity.Request, identity.Registration, string) error {
	return identity.Denied
}
func (e *editRotation) ValidateRotation(g identity.Grant, epoch uint64) error {
	if e == nil || missingEditValue(e.delegate) || g != e.grant || epoch != g.Owner.PinEpoch {
		return identity.Denied
	}
	next, t, ctx := e.delegate, e.turn, e.ctx
	e.delegate, e.turn, e.ctx = nil, nil, nil
	if t == nil || t.rotation != e || !t.consumed || t.finished || t.fresh(ctx) != nil {
		return identity.Denied
	}
	if err := next.ValidateRotation(g, epoch); err != nil || t.fresh(ctx) != nil {
		return identity.Denied
	}
	e.valid = true
	return nil
}

func (r *SQLEditRows) EditEnrollment(ctx context.Context, tx *sql.Tx, b EditCommitBinding, record EditRecord) (identity.EnrollmentAuthority, error) {
	if r == nil || r.turn == nil || r.turn.enrollment == nil {
		return nil, identity.Unavailable
	}
	t := r.turn
	if !t.consumed || t.rotation != nil || b != t.commit || record != t.record || b.Request.Purpose != identity.OpenPIN && b.Request.Purpose != identity.ErasePIN {
		return nil, identity.Denied
	}
	if _, err := t.active(ctx, tx, b.Operation); err != nil {
		return nil, err
	}
	enroll := t.enrollment
	t.enrollment = nil
	issuer, err := enroll(ctx, tx, b, record)
	if err != nil || missingEditValue(issuer) {
		return nil, identity.Unavailable
	}
	if _, err = t.active(ctx, tx, b.Operation); err != nil {
		return nil, err
	}
	t.rotation = &editRotation{delegate: issuer, grant: record.Grant, turn: t, ctx: ctx}
	return t.rotation, nil
}

func (t *editTurn) expectedEdit(m Mutation) (bool, error) {
	expected := t.before.Copy()
	o := &expected.Owner
	o.Revision++
	rotate := false
	switch t.request.Purpose {
	case identity.Phone:
		o.PhoneRef = t.target
	case identity.Email:
		o.MailRef = t.target
	case identity.OpenPIN, identity.ErasePIN:
		if t.rotation == nil || !t.rotation.valid {
			return false, identity.Denied
		}
		rotate = true
		o.PinEpoch++
		if t.request.Purpose == identity.ErasePIN {
			expected.EraseSet = true
		}
		for id, d := range expected.Machines {
			if d.Session == "" || d.Revoked {
				continue
			}
			d.Epoch++
			d.Revision++
			d.Unlocked = false
			if d.Epoch == 0 || d.Revision == 0 {
				return false, identity.Stale
			}
			expected.Machines[id] = d
		}
	default:
		return false, identity.Denied
	}
	kind := "identity_changed"
	if rotate {
		kind = "policy_changed"
	}
	if !reflect.DeepEqual(expected, m.Next.Registry) || m.Reply != (Result{}) || m.Next.Flow.Step() != identity.Done ||
		len(m.Outbox) != 1 || m.Outbox[0] != expected.Event(kind, t.actor.Scope.Device) {
		return false, identity.Stale
	}
	return rotate, nil
}

func (t *editTurn) notice(ctx context.Context, m Mutation) error {
	var records []pinRecipientRecord
	event, err := c.NewEventID()
	if err != nil {
		return identity.Unavailable
	}
	reg := m.Next.Registry
	ids := make([]string, 0, len(reg.Machines))
	for id := range reg.Machines {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		d := reg.Machines[id]
		if id == t.actor.Scope.Device || d.Revoked || d.Remote || d.Session == "" {
			continue
		}
		to := devices.Ticket{Scope: reg.Scope(id), Session: d.Session, Epoch: d.Epoch}
		if !reg.Current(to) {
			return identity.Stale
		}
		records = append(records, pinRecipientRecord{notify.Envelope{ID: event, Session: d.Session, Event: m.Outbox[0]}, to})
	}
	data := struct {
		Event      devices.Event
		Recipients []pinRecipientRecord
	}{m.Outbox[0], records}
	raw, err := json.Marshal(data)
	defer clear(raw)
	if err != nil || len(raw) > 2097152 {
		return identity.Unavailable
	}
	g := t.grant
	aad, _ := json.Marshal([]string{"authority.edit_event.v1", g.Environment, g.ClaimID, event})
	input := bytes.Clone(raw)
	defer clear(input)
	sealed, err := t.flows.Seal(ctx, aad, input)
	if err != nil || len(sealed) == 0 || len(sealed) > 4194304 || bytes.Equal(raw, sealed) {
		return identity.Unavailable
	}
	if err = t.fresh(ctx); err != nil {
		return err
	}
	if err = pinInsert(ctx, t.tx, `INSERT INTO authority.edit_event(environment,claim_id,event_id,sealed) VALUES($1,$2,$3,$4)`,
		g.Environment, g.ClaimID, event, sealed); err != nil {
		return err
	}
	var stored []byte
	if t.tx.QueryRowContext(ctx, `SELECT sealed FROM authority.edit_event WHERE environment=$1 AND claim_id=$2 AND event_id=$3`,
		g.Environment, g.ClaimID, event).Scan(&stored) != nil || !bytes.Equal(stored, sealed) {
		return identity.Stale
	}
	defer clear(stored)
	opened, err := t.flows.Open(ctx, aad, stored)
	defer clear(opened)
	if err != nil || !bytes.Equal(opened, raw) || ctx.Err() != nil {
		return identity.Unavailable
	}
	return nil
}

func (r *SQLEditRows) SaveEditCommit(ctx context.Context, tx *sql.Tx, b EditCommitBinding, record EditRecord, m Mutation) (int64, error) {
	if r == nil || r.turn == nil {
		return 0, identity.Unavailable
	}
	t := r.turn
	r.turn = nil
	if !t.consumed || b != t.commit || record != t.record || b.Action != "changeIdentity" {
		return 0, identity.Denied
	}
	m.Next.Registry = m.Next.Registry.Copy()
	m.Outbox = append([]devices.Event(nil), m.Outbox...)
	if _, err := t.active(ctx, tx, b.Operation); err != nil {
		return 0, err
	}
	rotate, err := t.expectedEdit(m)
	if err != nil {
		return 0, err
	}
	next := m.Next.Registry
	if rotate {
		if t.rotateHandles == nil || t.rotateHandles(ctx, tx, t.before.Copy(), next.Copy()) != nil || ctx.Err() != nil {
			return 0, identity.Unavailable
		}
	}
	if err := t.fresh(ctx); err != nil {
		return 0, err
	}
	if err := t.stageAccount(ctx, next.Owner); err != nil {
		return 0, err
	}
	if err := t.fresh(ctx); err != nil {
		return 0, err
	}
	edit := devices.IdentityEdit{Claim: t.grant, Flows: t.flows, Actor: t.actor, Grant: record.Grant, Request: t.request, Binding: t.expected,
		Proof: t.proofID, FlowVersion: t.version, RegistryVersion: t.fence.RegistryVersion}
	if err := t.vault.SaveIdentity(ctx, tx, edit, t.before, next); err != nil {
		return 0, err
	}
	// A callback shares this transaction. xmin and version alone cannot
	// distinguish a second write with the same logical version.
	if err := tx.QueryRowContext(ctx, `SELECT ctid::text FROM authority.registry
 WHERE environment=$1 AND account_id=$2 AND generation=$3 AND version=$4
 AND xmin=pg_current_xact_id()::xid FOR UPDATE`, t.grant.Environment, t.before.Owner.ID,
		t.before.Owner.Generation, t.fence.RegistryVersion+1).Scan(&t.registryRow); err != nil || t.registryRow == "" {
		return 0, identity.Stale
	}
	t.identitySaved = true
	record.Flow = m.Next.Flow
	if err := t.save(ctx, record, "committed", b.ProofID); err != nil {
		return 0, err
	}
	if err := t.fresh(ctx); err != nil {
		return 0, err
	}
	if err := t.notice(ctx, m); err != nil {
		return 0, err
	}
	if _, err = t.finish(ctx, tx, map[string]any{"state": "committed", "revision": int64(next.Owner.Revision)}, next); err != nil {
		return 0, err
	}
	return 1, nil
}

// A new phone affects both the keyed D1 index and the sealed profile. Resolve
// the old owner first. StorePerson verifies the new index after the D1 CAS.
func (t *editTurn) stageAccount(ctx context.Context, next identity.Owner) error {
	old := t.before.Owner
	key := c.Key{ID: old.ID, Generation: old.Generation}
	var person profile.Person
	var version uint64
	var index = t.phoneIndex
	var err error
	if t.request.Purpose == identity.Phone {
		if t.people.Environment != t.grant.Environment || t.phone == nil {
			return identity.Unavailable
		}
		person, version, err = t.people.LockRecord(ctx, t.tx, key)
		if err != nil || person.Key != key || person.Version >= math.MaxInt64 {
			return identity.Stale
		}
		if err = t.fresh(ctx); err != nil {
			return err
		}
		prior, err := t.phone(ctx, t.tx, old)
		if err != nil || prior != person.Phone || ctx.Err() != nil {
			return identity.Denied
		}
		k, err := t.people.ResolveExact(ctx, t.tx, "phone", prior)
		if err != nil || k != key {
			return identity.Stale
		}
	}
	if t.request.Purpose == identity.Phone || t.request.Purpose == identity.Email {
		if t.directory == nil {
			return identity.Unavailable
		}
		if err = t.fresh(ctx); err != nil {
			return err
		}
		newIndex, err := t.directory(ctx, t.tx, old, next)
		if err != nil || ctx.Err() != nil {
			return identity.Denied
		}
		if t.request.Purpose == identity.Phone {
			if err = t.fresh(ctx); err != nil {
				return err
			}
			phone, err := t.phone(ctx, t.tx, next)
			if err != nil || phone == "" || phone == person.Phone || phone == newIndex || newIndex == t.target || newIndex == index || ctx.Err() != nil {
				return identity.Denied
			}
			actual, err := t.people.PhoneIndex(ctx, phone)
			if err != nil || actual != newIndex || ctx.Err() != nil {
				return identity.Denied
			}
			person.Phone = phone
			person.Version++
			index = newIndex
		} else if newIndex != "" {
			return identity.Denied
		}
	}
	// No callback may substitute an account, including one updated earlier
	// in this transaction. The key is unique and the CAS returns one tuple.
	const q = `UPDATE d1.accounts SET version=version+1,phone_index=$5
 WHERE id=$1 AND generation=$2 AND version=$3 AND phone_index=$4 AND status='active' AND clock_timestamp()<$6::timestamptz
 AND epoch=$7 AND xmin<>pg_current_xact_id()::xid
 AND $5::text ~ '^[0-9a-f]{64}$' AND ($4=$5 OR NOT EXISTS(SELECT FROM d1.accounts other
 WHERE other.id<>$1 AND other.status<>'terminated' AND other.phone_index=$5))
 RETURNING ctid::text`
	if err = t.tx.QueryRowContext(ctx, q, old.ID, old.Generation, t.fence.AccountVersion, t.phoneIndex, index,
		t.deadline, t.fence.AccountEpoch).Scan(&t.accountRow); err != nil || t.accountRow == "" || ctx.Err() != nil {
		return identity.Stale
	}
	t.phoneIndex = index
	if t.request.Purpose == identity.Phone {
		if err = t.fresh(ctx); err != nil {
			return err
		}
		if err = t.people.StorePerson(ctx, t.tx, person, version); err != nil {
			return identity.Unavailable
		}
		k, err := t.people.ResolveExact(ctx, t.tx, "phone", person.Phone)
		if err != nil || k != key {
			return identity.Stale
		}
	}
	return nil
}
