package identity

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"maps"
	"regexp"
	"time"
)

// EntryClaimDDL is offline DDL after authority. ClaimID is a stable protected
// operation reference, unique across actions and installations in this environment.
// A lost response never allows deleting or overwriting its deduplication record.
const EntryClaimDDL = `CREATE TABLE authority.entry_claim (
 environment text NOT NULL CHECK(environment ~ '^[A-Za-z0-9_-]{1,96}$'),
 claim_id text NOT NULL CHECK(claim_id ~ '^[A-Za-z0-9_-]{1,96}$'),
 action text NOT NULL CHECK(action IN ('startAuth','cancelAuth','sendOTP','checkOTP','refreshLocked','unlock',
 'beginEdit','changeIdentity','createQR','approveQR','claimQR')),
 device text NOT NULL CHECK(device ~ '^[A-Za-z0-9_-]{1,96}$'),
 installation text NOT NULL CHECK(installation ~ '^[A-Za-z0-9_-]{1,96}$'),
 binding text NOT NULL CHECK(binding ~ '^[A-Za-z0-9_-]{1,96}$'),
 admitted_tx xid8 NOT NULL DEFAULT pg_current_xact_id(),
 admitted_at timestamptz NOT NULL CHECK(isfinite(admitted_at)),
 issue_ref text CHECK(issue_ref ~ '^[A-Za-z0-9_-]{1,96}$'),
 issue_flow text, issue_target text, issue_purpose text, issue_channel text,
 issued_at timestamptz, issue_expires timestamptz, issue_retry timestamptz,
 CHECK (num_nonnulls(issue_ref,issue_flow,issue_target,issue_purpose,issue_channel,
                     issued_at,issue_expires,issue_retry) IN (0,8)),
 CHECK (issue_ref IS NULL OR (issue_flow ~ '^[A-Za-z0-9_-]{1,96}$' AND issue_target ~ '^[A-Za-z0-9_-]{1,96}$'
        AND issued_at >= admitted_at AND issued_at < until_at AND issue_expires > issued_at
        AND issue_retry > issued_at AND isfinite(issue_expires) AND isfinite(issue_retry))),
 until_at timestamptz NOT NULL CHECK(isfinite(until_at) AND until_at > admitted_at),
 finalized_at timestamptz,
 denied boolean NOT NULL DEFAULT false,
 reply bytea CHECK(octet_length(reply) BETWEEN 2 AND 2048),
 PRIMARY KEY(environment,claim_id),
 UNIQUE(environment,issue_ref),
 CONSTRAINT entry_claim_issue_action CHECK (issue_ref IS NULL OR action IN ('startAuth','sendOTP','beginEdit')),
 CONSTRAINT entry_claim_required_issue CHECK (finalized_at IS NULL OR action NOT IN ('sendOTP','beginEdit') OR issue_ref IS NOT NULL),
 CONSTRAINT entry_claim_edit_channel CHECK (action<>'beginEdit' OR issue_ref IS NULL OR
        (issue_purpose='change_phone' AND issue_channel='sms') OR
        (issue_purpose IN ('change_email','change_open','change_erase') AND issue_channel='email')),
 CHECK (NOT denied OR action='checkOTP'),
 CHECK ((finalized_at IS NULL AND NOT denied AND reply IS NULL) OR
        (finalized_at IS NOT NULL AND finalized_at >= admitted_at AND finalized_at < until_at
         AND (issue_ref IS NULL OR (finalized_at>=issued_at AND finalized_at<issue_expires))
         AND denied = (reply IS NULL)))
);
REVOKE ALL ON TABLE authority.entry_claim FROM PUBLIC;`

const maxEntryNumber = 9007199254740991

var entryRef = regexp.MustCompile(`^[A-Za-z0-9_-]{1,96}$`)

// EntryGrant is issued by trusted admission for one immutable request. Its
// revalidator MUST bind the protected ClaimID and Binding to this exact key,
// action, signed evidence, origin, owner, installation, device, purpose, target
// and policy. For checkOTP, edits and QR commands admission must supply
// and revalidate FlowUntil against the exact locked request, including
// the original request deadline when reading a committed receipt.
// This deadline is private and never added to the scalar reply.
// It locks the current authority in D1 order and checks revocation,
// including during the permitted post-write state and receipt handoff. It
// never consumes a proof twice, calls a network service or completes tx.
type EntryGrant struct {
	Environment, Operation, Action, Device, Installation, Binding, ClaimID string
	Until, FlowUntil                                                       time.Time
	Revalidate                                                             func(context.Context, *sql.Tx) error
}

func (g EntryGrant) requiresFlowDeadline() bool {
	switch g.Action {
	case "checkOTP", "beginEdit", "changeIdentity", "createQR", "approveQR", "claimQR":
		return true
	}
	return false
}

func validEntryOperation(key string) bool {
	if len(key) == 0 || len(key) > 256 {
		return false
	}
	for i := 0; i < len(key); i++ {
		if key[i] < 0x21 || key[i] > 0x7e || key[i] == ',' {
			return false
		}
	}
	return true
}

// ValidOTPOperation distinguishes the signed verification key from the
// narrower issuance reference stored by the budget. Never normalize either.
func ValidOTPOperation(action, key string) bool {
	switch action {
	case "checkOTP":
		return validEntryOperation(key)
	case "beginEdit", "sendOTP":
		return entryRef.MatchString(key)
	default:
		return false
	}
}

func (g EntryGrant) valid() bool {
	if g.requiresFlowDeadline() && g.FlowUntil.IsZero() {
		return false
	}
	if g.Revalidate == nil || g.Until.IsZero() || !validEntryOperation(g.Operation) || g.Operation == g.ClaimID {
		return false
	}
	for _, id := range []string{g.Environment, g.ClaimID, g.Device, g.Installation, g.Binding} {
		if !entryRef.MatchString(id) {
			return false
		}
	}
	switch g.Action {
	case "startAuth", "cancelAuth", "sendOTP", "checkOTP", "unlock", "refreshLocked",
		"changeIdentity", "createQR", "approveQR", "claimQR":
		return true
	case "beginEdit":
		return entryRef.MatchString(g.Operation)
	}
	return false
}

func entryNow(ctx context.Context, tx *sql.Tx) (time.Time, error) {
	if enrollmentOTPNil(ctx) || ctx.Err() != nil || tx == nil {
		return time.Time{}, Unavailable
	}
	var at time.Time
	if tx.QueryRowContext(ctx, `SELECT clock_timestamp() WHERE current_setting('transaction_isolation')='serializable'`).Scan(&at) != nil || at.IsZero() || ctx.Err() != nil {
		return time.Time{}, Unavailable
	}
	return at.UTC(), nil
}

// Persist the same deadline that gates mutation, reauthorization, and read
// commit. A cancellation can still retire an already expired flow.
func (g EntryGrant) deadline() time.Time {
	until := g.Until.UTC()
	if g.requiresFlowDeadline() && g.FlowUntil.UTC().Before(until) {
		until = g.FlowUntil.UTC()
	}
	return until.Truncate(time.Microsecond)
}

// Start the monotonic interval before querying the database. This deliberately
// counts all network/driver wait, including commit, against the remaining time.
// A local clock ahead of the database can shorten a grant but never prolong it.
type entrySample struct {
	db, started time.Time
}

func sampleEntry(ctx context.Context, tx *sql.Tx) (entrySample, error) {
	start := time.Now()
	at, err := entryNow(ctx, tx)
	if err != nil {
		return entrySample{}, err
	}
	return entrySample{db: at, started: start}, nil
}

func (s entrySample) before(until time.Time) bool {
	now := time.Now()
	return now.Before(until) && s.db.Add(now.Sub(s.started)).Before(until)
}

// A flow may outlive its first OTP. Cooldown is not an authorization deadline.
func (g EntryGrant) cutoff(reply map[string]any, issue time.Time) time.Time {
	until := g.deadline()
	if !issue.IsZero() && issue.Before(until) {
		until = issue
	}
	for _, field := range []string{"expires_at", "locked_until"} {
		if millis, ok := reply[field].(int64); ok {
			if t := time.UnixMilli(millis).UTC(); t.Before(until) {
				until = t
			}
		}
	}
	return until
}

func (g EntryGrant) authorized(ctx context.Context, tx *sql.Tx, until time.Time) (entrySample, error) {
	if enrollmentOTPNil(ctx) || ctx.Err() != nil || tx == nil || !g.valid() || until.After(g.deadline()) {
		return entrySample{}, Unavailable
	}
	start, err := sampleEntry(ctx, tx)
	if err != nil {
		return entrySample{}, err
	}
	if !start.before(until) {
		return entrySample{}, Expired
	}
	if g.Revalidate(ctx, tx) != nil {
		return entrySample{}, Denied
	}
	at, err := sampleEntry(ctx, tx)
	if err != nil {
		return entrySample{}, err
	}
	if at.db.Before(start.db) || !start.before(until) || !at.before(until) {
		return entrySample{}, Expired
	}
	if ctx.Err() != nil {
		return entrySample{}, Unavailable
	}
	return at, nil
}

func (g EntryGrant) Check(ctx context.Context, tx *sql.Tx) error {
	_, err := g.authorized(ctx, tx, g.deadline())
	return err
}

// lockOwner supplements the installation and destination checks in Revalidate.
// For signup the authority must reserve the unused phone under the same locks.
func (g EntryGrant) lockOwner(ctx context.Context, tx *sql.Tx, o Owner) error {
	if enrollmentOTPNil(ctx) || ctx.Err() != nil || tx == nil {
		return Unavailable
	}
	var rev uint64
	if tx.QueryRowContext(ctx, `SELECT revision FROM d1.control WHERE singleton AND environment=$1 FOR SHARE`,
		g.Environment).Scan(&rev) != nil || rev == 0 || rev > maxEntryNumber {
		return Unavailable
	}
	if ctx.Err() != nil {
		return Unavailable
	}
	if o == (Owner{}) {
		return nil
	}
	if !o.valid() || !entryRef.MatchString(o.ID) {
		return Denied
	}
	var epoch uint64
	if tx.QueryRowContext(ctx, `SELECT epoch FROM d1.accounts WHERE id=$1 AND generation=$2 AND status='active' FOR SHARE`,
		o.ID, o.Generation).Scan(&epoch) != nil || epoch == 0 {
		return Denied
	}
	const q = `SELECT revision FROM authority.principal p
 WHERE p.environment=$1 AND p.account_id=$2 AND p.generation=$3 AND p.pin_epoch=$4
 AND NOT EXISTS (SELECT FROM authority.retired r WHERE r.environment=p.environment
 AND r.account_id=p.account_id AND r.generation=p.generation) FOR SHARE OF p`
	if tx.QueryRowContext(ctx, q, g.Environment, o.ID, o.Generation, o.PinEpoch).Scan(&rev) != nil || rev != o.Revision || ctx.Err() != nil {
		return Denied
	}
	return nil
}

// A non-issued start cannot leave a dispatch behind. Check the same protected
// operation on both sides of the flow mutation and on committed readback.
func (g EntryGrant) unusedIssue(ctx context.Context, tx *sql.Tx) error {
	var unused bool
	if tx.QueryRowContext(ctx, `SELECT NOT EXISTS(SELECT FROM otp.challenge WHERE environment=$1 AND issue_op=$2)`, g.Environment, g.Operation).Scan(&unused) != nil || ctx.Err() != nil {
		return Unavailable
	}
	if !unused {
		return Stale
	}
	return nil
}

func (g EntryGrant) Claim(ctx context.Context, tx *sql.Tx, key, action string) (time.Time, error) {
	if g.Operation != key || g.Action != action {
		return time.Time{}, Denied
	}
	start, err := g.authorized(ctx, tx, g.deadline())
	if err != nil {
		return time.Time{}, err
	}
	// xmin alone can also identify a new version of a pre-existing row. Refuse
	// to admit an already reserved operation, before the flow writer can issue.
	if action == "sendOTP" || action == "startAuth" || action == "beginEdit" {
		if err := g.unusedIssue(ctx, tx); err != nil {
			return time.Time{}, err
		}
		if !start.before(g.deadline()) {
			return time.Time{}, Expired
		}
	}
	const q = `INSERT INTO authority.entry_claim
 (environment,claim_id,action,device,installation,binding,until_at,admitted_at)
 VALUES ($1,$2,$3,$4,$5,$6,$7,clock_timestamp())
 ON CONFLICT (environment,claim_id) DO NOTHING`
	r, err := tx.ExecContext(ctx, q, g.Environment, g.ClaimID, g.Action, g.Device, g.Installation, g.Binding, g.deadline())
	if err != nil || enrollmentOTPNil(r) || ctx.Err() != nil {
		return time.Time{}, Unavailable
	}
	n, err := r.RowsAffected()
	if err != nil {
		return time.Time{}, Unavailable
	}
	if n != 1 {
		return time.Time{}, Stale
	}
	at, err := g.authorized(ctx, tx, g.deadline())
	if err != nil {
		return time.Time{}, err
	}
	if at.db.Before(start.db) || !start.before(g.deadline()) {
		return time.Time{}, Expired
	}
	return at.db, nil
}

// Allow only the public outcome of these commands. No arbitrary strings,
// proof envelopes, private ticket material or client-selected maps.
func validEntryReply(action string, reply map[string]any) bool {
	number := func(key string) int64 {
		v, _ := reply[key].(int64)
		if v <= 0 || v > maxEntryNumber {
			return 0
		}
		return v
	}
	text := func(key string) string { v, _ := reply[key].(string); return v }
	state, next := text("state"), text("next")
	switch action {
	case "beginEdit":
		return len(reply) == 5 && entryRef.MatchString(text("flow_id")) && entryRef.MatchString(text("challenge_id")) &&
			(next == string(SMS) || next == string(Mail)) && number("expires_at") > 0 && number("retry_at") > 0
	case "changeIdentity":
		return len(reply) == 2 && state == "committed" && number("revision") > 0
	case "createQR":
		return len(reply) == 2 && entryRef.MatchString(text("challenge_id")) && number("expires_at") > 0
	case "approveQR":
		return len(reply) == 1 && (state == "approved" || state == "rejected")
	case "claimQR":
		return len(reply) == 2 && entryRef.MatchString(text("flow_id")) && next == string(PIN)
	case "startAuth":
		// Both login (email) and enrollment (sms) use this projection.
		// retry_at is optional, and only when an issuance exists.
		_, retry := reply["retry_at"]
		if retry && number("retry_at") == 0 {
			return false
		}
		return (len(reply) == 3 && !retry || len(reply) == 4 && retry) &&
			entryRef.MatchString(text("flow_id")) && (next == string(SMS) || next == string(Mail)) && number("expires_at") > 0
	case "cancelAuth":
		return len(reply) == 1 && state == "cancelled"
	case "sendOTP":
		return len(reply) == 3 && entryRef.MatchString(text("challenge_id")) && number("expires_at") > 0 && number("retry_at") > 0
	case "checkOTP":
		return len(reply) == 2 && (next == "email" || next == "profile" || next == "pin" || next == "edit") && number("revision") > 0
	case "unlock", "refreshLocked":
		if number("server_time") == 0 || number("control_revision") == 0 {
			return false
		}
		if state == "timed" {
			return len(reply) == 4 && number("locked_until") > number("server_time")
		}
		if action == "refreshLocked" {
			return len(reply) == 3 && (state == "pin" || state == "remote" || state == "revoked")
		}
		if state == "open" {
			return len(reply) == 6 && number("generation") > 0 && number("epoch") > 0 && number("pin_epoch") > 0
		}
		return len(reply) == 3 && (state == "locked" || state == "wrong" || state == "start_over" || state == "revoked" || state == "unavailable")
	}
	return false
}

func validEditIssue(p Purpose, channel Step) bool {
	return p == Phone && channel == SMS ||
		(p == Email || p == OpenPIN || p == ErasePIN) && channel == Mail
}

// Use the same purpose/channel policy before CAS and on committed readback.
func (g EntryGrant) allowsIssue(p Purpose, channel Step, expires time.Time) bool {
	switch g.Action {
	case "beginEdit":
		return validEditIssue(p, channel) && !expires.After(g.FlowUntil)
	case "startAuth":
		return p == Login && channel == Mail || (p == Signup || p == Replace) && channel == SMS
	case "sendOTP":
		return p == Login && channel == Mail || (p == Signup || p == Replace) && (channel == SMS || channel == Mail) ||
			validEditIssue(p, channel)
	}
	return false
}

// bindIssue is called by the serializable flow writer before its CAS, using
// the same Binding, dispatch, and trusted DB instant passed to OTPBudget.
// Require the top-level transaction that executed OTPBudget.Reserve.
// xmin is compared only while that new version is locked, never persisted
// or used to prove identity across transactions. Do not use savepoints here.
// An older queued challenge cannot authorize a new claim or another flow.
func (g EntryGrant) bindIssue(ctx context.Context, tx *sql.Tx, at time.Time, d Dispatch) error {
	at, d.Expires, d.Retry = at.UTC(), d.Expires.UTC(), d.Retry.UTC()
	b := d.Scope
	if !g.allowsIssue(b.Purpose, b.Channel, d.Expires) || b.Device != g.Device ||
		!entryRef.MatchString(g.Operation) || !entryRef.MatchString(b.FlowID) ||
		!entryRef.MatchString(b.ChallengeID) || !entryRef.MatchString(b.DestinationRef) ||
		at.IsZero() || !d.Expires.After(at) || d.Expires.After(at.Add(10*time.Minute)) || !d.Retry.After(at) {
		return Denied
	}
	for _, t := range []time.Time{at, d.Expires, d.Retry} {
		if t.Nanosecond()%1000 != 0 {
			return Denied
		}
	}
	until := g.cutoff(nil, d.Expires)
	start, err := g.authorized(ctx, tx, until)
	if err != nil {
		return err
	}
	if start.db.Before(at) {
		return Denied
	}
	const q = `WITH issued AS (
 SELECT challenge_id FROM otp.challenge
 WHERE environment=$1 AND device=$4 AND challenge_id=$8 AND issue_op=$9 AND flow_id=$10
 AND destination_ref=$11 AND purpose=$12 AND channel=$13 AND issued_at=$14 AND expires_at=$15
 AND xmin=pg_current_xact_id()::xid AND retry_at=$16 AND state='queued' AND tag IS NULL AND issued_at<=clock_timestamp()
 AND expires_at>clock_timestamp() FOR UPDATE
)
UPDATE authority.entry_claim SET issue_ref=issued.challenge_id,issue_flow=$10,
 issue_target=$11,issue_purpose=$12,issue_channel=$13,issued_at=$14,issue_expires=$15,
 issue_retry=$16 FROM issued
 WHERE environment=$1 AND claim_id=$2 AND action=$3 AND device=$4 AND installation=$5
 AND binding=$6 AND until_at=$7 AND admitted_tx=pg_current_xact_id()
 AND admitted_at<=$14 AND until_at>clock_timestamp() AND finalized_at IS NULL
 AND issue_ref IS NULL AND NOT denied AND reply IS NULL`
	r, err := tx.ExecContext(ctx, q, g.Environment, g.ClaimID, g.Action, g.Device, g.Installation,
		g.Binding, g.deadline(), b.ChallengeID, g.Operation, b.FlowID, b.DestinationRef,
		b.Purpose, b.Channel, at, d.Expires, d.Retry)
	if err != nil || enrollmentOTPNil(r) || ctx.Err() != nil {
		return Unavailable
	}
	if n, err := r.RowsAffected(); err != nil || n != 1 {
		return Stale
	}
	end, err := g.authorized(ctx, tx, until)
	if err != nil {
		return err
	}
	if end.db.Before(start.db) || !start.before(until) {
		return Expired
	}
	return nil
}

// Check the exact issued challenge instead of inferring a cooldown from
// expiry. Issue caps expiry at the flow deadline but never clips retry_at.
func (g EntryGrant) issuanceReply(ctx context.Context, tx *sql.Tx, reply map[string]any, durable bool) (time.Time, error) {
	retry, issued := reply["retry_at"].(int64)
	if !issued {
		switch g.Action {
		case "beginEdit", "sendOTP":
			return time.Time{}, Denied
		case "createQR":
			if reply["expires_at"] != g.FlowUntil.UnixMilli() {
				return time.Time{}, Denied
			}
		case "startAuth":
			return time.Time{}, g.unusedIssue(ctx, tx)
		}
		return time.Time{}, nil
	}
	// OTPBudget stores the protected operation in issue_op. ClaimID is
	// the independent entry deduplication reference. Never interchange them.
	// The OTP adapter checks its exact expected destination and immutable
	// owner before Save. Revalidate rechecks the signed target, installation
	// and epoch under those locks. A durable Read must not require 'queued'.
	const q = `SELECT c.flow_id,c.challenge_id,c.channel,c.purpose,c.destination_ref,c.issued_at,c.expires_at,c.retry_at
 FROM otp.challenge c JOIN authority.entry_claim a ON a.environment=c.environment AND a.device=c.device
 AND a.issue_ref=c.challenge_id AND a.issue_flow=c.flow_id AND a.issue_target=c.destination_ref
 AND a.issue_purpose=c.purpose AND a.issue_channel=c.channel AND a.issued_at=c.issued_at
 AND a.issue_expires=c.expires_at AND a.issue_retry=c.retry_at
 WHERE c.environment=$1 AND c.issue_op=$2 AND c.device=$3 AND a.claim_id=$4 AND a.action=$5
 AND a.installation=$6 AND a.binding=$7 AND a.until_at=$8 AND NOT a.denied
 AND a.admitted_at<=c.issued_at AND a.until_at>clock_timestamp() AND c.issued_at<=clock_timestamp()
 AND c.expires_at>clock_timestamp()
 AND (($9::boolean AND a.finalized_at IS NOT NULL AND a.reply IS NOT NULL
       AND a.finalized_at>=c.issued_at AND a.finalized_at<c.expires_at AND a.finalized_at<=clock_timestamp())
   OR (NOT $9 AND a.finalized_at IS NULL AND a.reply IS NULL AND c.state='queued'
       AND c.tag IS NULL AND a.admitted_tx=pg_current_xact_id() AND c.xmin=pg_current_xact_id()::xid))
 FOR SHARE OF a,c`
	var flow, challenge, channel, target string
	var purpose Purpose
	var start, expires, again time.Time
	if tx.QueryRowContext(ctx, q, g.Environment, g.Operation, g.Device, g.ClaimID, g.Action, g.Installation, g.Binding, g.deadline(), durable).Scan(
		&flow, &challenge, &channel, &purpose, &target, &start, &expires, &again) != nil || ctx.Err() != nil {
		return time.Time{}, Unavailable
	}
	if !entryRef.MatchString(flow) || !entryRef.MatchString(challenge) || !entryRef.MatchString(target) ||
		!expires.After(start) || expires.After(start.Add(10*time.Minute)) || !again.After(start) || again.UnixMilli() != retry {
		return time.Time{}, Denied
	}
	if !g.allowsIssue(purpose, Step(channel), expires) ||
		g.Action == "beginEdit" && (reply["flow_id"] != flow || reply["next"] != channel) {
		return time.Time{}, Denied
	}
	public, ok := reply["expires_at"].(int64)
	if !ok {
		return time.Time{}, Denied
	}
	if g.Action == "startAuth" {
		if reply["flow_id"] != flow || reply["next"] != channel || public < expires.UnixMilli() {
			return time.Time{}, Denied
		}
	} else if reply["challenge_id"] != challenge || reply["expires_at"] != expires.UnixMilli() {
		return time.Time{}, Denied
	}
	return expires.UTC(), nil
}

// Finish owns no transaction outcome. The caller must roll back on any error,
// including a failed post-write check. Only Read may hand out a committed reply.
func (g EntryGrant) Finish(ctx context.Context, tx *sql.Tx, reply map[string]any, denied bool) (int64, error) {
	if denied {
		if reply != nil || g.Action != "checkOTP" {
			return 0, Denied
		}
	} else if !validEntryReply(g.Action, reply) {
		return 0, Denied
	}
	// Every accepted field is scalar. Freeze the validated reply before invoking
	// the supervisor, which can legitimately update the caller's operation state.
	reply = maps.Clone(reply)
	start, err := g.authorized(ctx, tx, g.cutoff(reply, time.Time{}))
	if err != nil {
		return 0, err
	}
	issue, err := g.issuanceReply(ctx, tx, reply, false)
	if err != nil {
		return 0, err
	}
	until := g.cutoff(reply, issue)
	var data []byte
	if !denied {
		data, err = json.Marshal(reply)
		if err != nil || len(data) > 2048 {
			return 0, Unavailable
		}
	}
	// Revalidate after the challenge lock. Use one database timestamp for the
	// comparison and the row value, then recheck after all statement waits.
	ready, err := g.authorized(ctx, tx, until)
	if err != nil {
		return 0, err
	}
	if ready.db.Before(start.db) || !start.before(until) {
		return 0, Expired
	}
	if server, ok := reply["server_time"].(int64); ok && server > ready.db.UnixMilli() {
		return 0, Denied
	}
	const q = `WITH stamp AS MATERIALIZED (SELECT clock_timestamp() AS at)
 UPDATE authority.entry_claim SET finalized_at=stamp.at,denied=$8,reply=CASE WHEN $8 THEN NULL ELSE $9::bytea END
 FROM stamp WHERE environment=$1 AND claim_id=$2 AND action=$3 AND device=$4 AND installation=$5
 AND binding=$6 AND until_at=$7 AND finalized_at IS NULL AND NOT denied AND reply IS NULL
 AND admitted_tx=pg_current_xact_id() AND (issue_ref IS NOT NULL)=$10
 AND stamp.at>=admitted_at AND stamp.at<until_at AND stamp.at<$11::timestamptz
 AND (issue_ref IS NULL OR (stamp.at>=issued_at AND stamp.at<issue_expires))
 RETURNING finalized_at`
	var finalized time.Time
	err = tx.QueryRowContext(ctx, q, g.Environment, g.ClaimID, g.Action, g.Device, g.Installation, g.Binding, g.deadline(), denied, data, !issue.IsZero(), until).Scan(&finalized)
	if ctx.Err() != nil {
		return 0, Unavailable
	}
	if err == sql.ErrNoRows {
		return 0, Stale
	}
	if err != nil {
		return 0, Unavailable
	}
	end, err := g.authorized(ctx, tx, until)
	if err != nil {
		return 0, err
	}
	if finalized.Before(ready.db) || end.db.Before(finalized) || !start.before(until) || !ready.before(until) || !end.before(until) {
		return 0, Expired
	}
	return 1, nil
}

// Read is a separate, authorized read of an already committed operation.
// The caller keeps the independent admission fence until the response handoff.
func (g EntryGrant) Read(ctx context.Context, db *sql.DB) (map[string]any, error) {
	if enrollmentOTPNil(ctx) || ctx.Err() != nil || db == nil || !g.valid() {
		return nil, Unavailable
	}
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return nil, Unavailable
	}
	defer tx.Rollback()
	start, err := g.authorized(ctx, tx, g.deadline())
	if err != nil {
		return nil, err
	}
	const q = `SELECT reply,issue_ref,finalized_at FROM authority.entry_claim WHERE environment=$1 AND claim_id=$2
 AND action=$3 AND device=$4 AND installation=$5 AND binding=$6 AND until_at=$7
 AND finalized_at>=admitted_at AND finalized_at<until_at AND finalized_at<=clock_timestamp()
 AND NOT denied AND until_at>clock_timestamp() FOR SHARE`
	var data []byte
	var issue sql.NullString
	var finalized time.Time
	if tx.QueryRowContext(ctx, q, g.Environment, g.ClaimID, g.Action, g.Device, g.Installation, g.Binding, g.deadline()).Scan(&data, &issue, &finalized) != nil || ctx.Err() != nil || finalized.IsZero() || len(data) < 2 || len(data) > 2048 {
		return nil, Denied
	}
	var reply map[string]any
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	if decoder.Decode(&reply) != nil {
		return nil, Denied
	}
	for k, v := range reply {
		if n, ok := v.(json.Number); ok {
			x, err := n.Int64()
			if err != nil {
				return nil, Denied
			}
			reply[k] = x
		}
	}
	_, issued := reply["retry_at"]
	if !validEntryReply(g.Action, reply) || issue.Valid != issued ||
		issue.Valid && (!entryRef.MatchString(issue.String) || (g.Action != "startAuth" && reply["challenge_id"] != issue.String)) {
		return nil, Denied
	}
	expires, err := g.issuanceReply(ctx, tx, reply, true)
	if err != nil {
		return nil, err
	}
	canonical, err := json.Marshal(reply)
	if err != nil || !bytes.Equal(canonical, data) {
		return nil, Denied
	}
	until := g.cutoff(reply, expires)
	end, err := g.authorized(ctx, tx, until)
	if err != nil {
		return nil, err
	}
	if end.db.Before(start.db) || end.db.Before(finalized) || !finalized.Before(until) || !start.before(until) {
		return nil, Expired
	}
	if server, ok := reply["server_time"].(int64); ok && server > finalized.UnixMilli() {
		return nil, Denied
	}
	if ctx.Err() != nil || tx.Commit() != nil || ctx.Err() != nil {
		return nil, Unavailable
	}
	// Include the commit wait and any intervening clock rollback. Neither
	// packet expiry nor a longer-lived grant extends an issued OTP deadline.
	if !start.before(until) || !end.before(until) {
		return nil, Expired
	}
	return reply, nil
}
