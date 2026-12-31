package identity

import (
	"context"
	"database/sql"
	"sync/atomic"
	"time"
)

// ChallengeDeadlineDDL is offline DDL after mobile_rows.sql. Reuse the same
// deferred guard without fabricating a mobile fact for enrollment or workspace
// mail. The writer needs only INSERT on this table. Retain the claim reference
// and timestamps, never the destination, verification or protected payload.
const ChallengeDeadlineDDL = `CREATE TABLE authority.challenge_deadline (
 environment text NOT NULL, claim_id text NOT NULL,
 admitted_at timestamptz NOT NULL CHECK (isfinite(admitted_at)),
 until_at timestamptz NOT NULL CHECK (isfinite(until_at) AND until_at > admitted_at),
 PRIMARY KEY (environment,claim_id),
 FOREIGN KEY (environment,claim_id) REFERENCES authority.entry_claim
);
CREATE CONSTRAINT TRIGGER mobile_commit_deadline AFTER INSERT ON authority.challenge_deadline
 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION authority.mobile_commit_guard();
REVOKE ALL ON TABLE authority.challenge_deadline FROM PUBLIC;`

// Ensure that the fixed table has the expected transaction-end constraint.
// A clock read before the caller's Commit cannot fence a delayed commit.
func requireCommitDeadline(ctx context.Context, tx *sql.Tx, table string) error {
	const q = `SELECT EXISTS (SELECT FROM pg_catalog.pg_trigger t WHERE t.tgrelid=$1::regclass
 AND t.tgname='mobile_commit_deadline' AND t.tgfoid='authority.mobile_commit_guard()'::regprocedure
 AND t.tgdeferrable AND t.tginitdeferred AND t.tgtype=5 AND t.tgenabled IN ('O','A'))
 AND current_setting('session_replication_role')='origin' AND current_setting('transaction_isolation')='serializable'`
	var ok bool
	if enrollmentOTPNil(ctx) || ctx.Err() != nil || tx == nil || tx.QueryRowContext(ctx, q, table).Scan(&ok) != nil || !ok {
		return Unavailable
	}
	if _, err := tx.ExecContext(ctx, `SET CONSTRAINTS authority.mobile_commit_deadline DEFERRED`); err != nil || ctx.Err() != nil {
		return Unavailable
	}
	return nil
}

// SQLChallenge is immutable admission data for a single send or check. The
// supervisor binds Expected, Request, Limits, installation and owner to the
// authenticated payload and current policy in Grant.Revalidate.
type SQLChallenge struct {
	Grant    EntryGrant
	Vault    FlowVault
	Request  Request
	Owner    Owner
	Expected Binding
	Limits   Limits
	used     atomic.Bool
	turn     atomic.Pointer[challengeTurn]
}

type challengeTurn struct {
	claimTx string
	grant   EntryGrant
	vault   FlowVault
	binding Binding
	old     Flow
	version uint64
	at      time.Time
	limits  Limits
}

// All SQL uses the same keys and transaction as host.OTPBudget and OTPProof.
const challengeScope = `c.environment=$1 AND c.challenge_id=$2 AND c.flow_id=$3
 AND c.device=$4 AND c.destination_ref=$5 AND c.purpose=$6 AND c.channel=$7`

func challengeArgs(env string, b Binding) []any {
	return []any{env, b.ChallengeID, b.FlowID, b.Device, b.DestinationRef, b.Purpose, b.Channel}
}

// The host only binds OTP capabilities for sendOTP and checkOTP. startAuth
// goes through CommitFlow. FlowUntil on a check must identify the actual
// request deadline, independently of a shorter installation or grant TTL.
func otpGrantMatches(g EntryGrant, v FlowVault, r Request, b Binding) bool {
	return g.valid() && g.Environment == v.Environment && ValidOTPOperation(g.Action, g.Operation) &&
		b.FlowID == r.FlowID && b.Device == r.Device && b.Device == g.Device && b.Purpose == r.Purpose &&
		entryRef.MatchString(b.ChallengeID) && entryRef.MatchString(b.DestinationRef) &&
		!r.Until.IsZero() && flowUTC(r.Until) == r.Until &&
		(g.Action == "sendOTP" || g.Action == "checkOTP" && g.FlowUntil.Equal(r.Until))
}

// Capture immutable admission before calling any supervisor callback. Publish
// the turn to Save only after the channel-specific caller accepts the lock.
func (s *SQLChallenge) lock(ctx context.Context, tx *sql.Tx, key string) (*challengeTurn, error) {
	if s == nil || !s.used.CompareAndSwap(false, true) {
		return nil, Unavailable
	}
	g, v, b, r, o, limits := s.Grant, s.Vault, s.Expected, s.Request, s.Owner, s.Limits
	r.Until = r.Until.UTC()
	if !otpGrantMatches(g, v, r, b) || (r.Purpose == Signup) != (o == (Owner{})) {
		return nil, Denied
	}
	switch r.Purpose {
	case Signup, Replace:
		if !r.Platform.Mobile() || b.Channel != SMS && b.Channel != Mail ||
			b.Channel == SMS && b.DestinationRef != r.PhoneRef {
			return nil, Denied
		}
	case Login:
		if b.Channel != Mail || b.DestinationRef != o.MailRef || (r.Platform != "PA" && r.Platform != "TA" && !r.Platform.Desktop()) {
			return nil, Denied
		}
	default:
		return nil, Denied
	}
	claimed, err := g.Claim(ctx, tx, key, g.Action)
	if err != nil {
		return nil, err
	}
	if err := g.lockOwner(ctx, tx, o); err != nil {
		return nil, err
	}
	f, n, err := v.Load(ctx, tx, r.FlowID)
	if err != nil {
		return nil, err
	}
	if n == 0 {
		// A server-admitted first SMS may create its flow in the same
		// transaction. Neither a missing login nor a check can do so.
		if g.Action != "sendOTP" || b.Channel != SMS || r.Purpose != Signup && r.Purpose != Replace {
			return nil, Stale
		}
		var unused bool
		if tx.QueryRowContext(ctx, `SELECT NOT EXISTS (SELECT FROM otp.challenge
 WHERE environment=$1 AND flow_id=$2)`, g.Environment, r.FlowID).Scan(&unused) != nil || ctx.Err() != nil {
			return nil, Unavailable
		}
		if !unused {
			return nil, Stale
		}
		f, err = Start(claimed, r, o)
		if err != nil || !validFlowRecord(r.FlowID, f) {
			return nil, Denied
		}
	}
	if n >= maxEntryNumber || f.req != r || f.owner != o || f.step != b.Channel || f.mailOK {
		return nil, Stale
	}
	if f.dest != b.DestinationRef {
		if g.Action != "sendOTP" || b.Channel != Mail || !f.smsOK || f.dest != "" || r.Purpose == Login {
			return nil, Denied
		}
	}
	t := &challengeTurn{grant: g, vault: v, binding: b, old: f, version: n, limits: limits}
	// A failed host capability check may end the transaction without Save.
	// Hold only its xid8 identity in the operation, never a live Tx handle.
	const admission = `SELECT admitted_tx::text FROM authority.entry_claim
 WHERE environment=$1 AND claim_id=$2 AND admitted_tx=pg_current_xact_id() AND finalized_at IS NULL`
	if tx.QueryRowContext(ctx, admission, g.Environment, g.ClaimID).Scan(&t.claimTx) != nil || t.claimTx == "" {
		return nil, Unavailable
	}
	if err = t.lockChallenge(ctx, tx, claimed); err != nil {
		return nil, err
	}
	return t, nil
}

func (t *challengeTurn) lockChallenge(ctx context.Context, tx *sql.Tx, claimed time.Time) error {
	g, b, f := t.grant, t.binding, t.old
	until := g.cutoff(nil, f.req.Until)
	if g.Action == "checkOTP" {
		if f.otp.binding != b || f.otp.left <= 0 || t.version == 0 {
			return Denied
		}
		var expires, retry time.Time
		const q = `SELECT c.expires_at,c.retry_at FROM otp.challenge c WHERE ` + challengeScope +
			` AND c.state='ready' AND (c.tag IS NULL)=(c.channel='sms')
 AND c.issued_at<=clock_timestamp() AND c.expires_at>clock_timestamp() FOR UPDATE OF c`
		if tx.QueryRowContext(ctx, q, challengeArgs(g.Environment, b)...).Scan(&expires, &retry) != nil ||
			!expires.Equal(f.otp.expires) || !retry.Equal(f.otp.retry) {
			return Denied
		}
		until = g.cutoff(nil, f.otp.expires)
	} else {
		l := t.limits
		if l.Lifetime <= 0 || l.Cooldown <= 0 || l.MaxAttempts <= 0 || l.MaxSends <= 0 ||
			b.ChallengeID == f.otp.binding.ChallengeID {
			return Denied
		}
	}
	at, err := g.authorized(ctx, tx, until)
	if err != nil {
		return err
	}
	if at.db.Before(claimed) || !f.valid(at.db) || at.db != flowUTC(at.db) {
		return Expired
	}
	t.at = at.db
	return nil
}

// Check the exact policy outcome without reserving twice. SaveIssued binds
// the matching queued outbox row to this transaction and pending claim.
func (t *challengeTurn) issuance(next Flow, d Dispatch) error {
	b, f, l := t.binding, t.old, t.limits
	if t.grant.Action != "sendOTP" || d.Scope != b || f.sends >= l.MaxSends || t.at.Before(f.otp.retry) {
		return Denied
	}
	if f.dest == "" {
		if f.BindMail(t.at, b.DestinationRef) != nil {
			return Denied
		}
	}
	until := t.at.Add(l.Lifetime)
	if f.req.Until.Before(until) {
		until = f.req.Until
	}
	retry := t.at.Add(l.Cooldown)
	if d.Expires != until || d.Retry != retry {
		return Stale
	}
	f.otp = challenge{b, until, retry, l.MaxAttempts}
	f.sends++
	if f != next {
		return Stale
	}
	return nil
}

// The proof is consumed even on a wrong code. Only a matched proof consumes
// the challenge. Never call VerifyOnce again during persistence.
func (t *challengeTurn) checked(ctx context.Context, tx *sql.Tx, next Flow) (bool, error) {
	if t.grant.Action != "checkOTP" || t.version == 0 || t.old.otp.binding != t.binding || t.old.otp.left <= 0 {
		return false, Denied
	}
	const q = `SELECT p.matched,c.state,c.expires_at,c.tag IS NULL
 FROM otp.challenge c JOIN otp.proof p ON p.environment=c.environment AND p.challenge_id=c.challenge_id
 WHERE ` + challengeScope + ` AND p.operation_id=$8 AND p.consumed_at IS NOT NULL
 AND c.issued_at<=p.staged_at AND p.consumed_at>=p.staged_at AND p.consumed_at>=$9
 AND p.consumed_at<=clock_timestamp() AND p.xmin=pg_current_xact_id()::xid
 AND (NOT p.matched OR c.xmin=pg_current_xact_id()::xid)
 AND (p.replay_tag IS NOT NULL)=(c.channel='sms' AND p.matched)
 AND c.expires_at>clock_timestamp() FOR UPDATE OF c,p`
	args := append(challengeArgs(t.grant.Environment, t.binding), t.grant.Operation, t.at)
	var matched, empty bool
	var state string
	var expires time.Time
	if tx.QueryRowContext(ctx, q, args...).Scan(&matched, &state, &expires, &empty) != nil ||
		ctx.Err() != nil || !t.old.otp.expires.Equal(expires) {
		return false, Unavailable
	}
	want := t.old
	if !matched {
		if state != "ready" || empty != (t.binding.Channel == SMS) || want.otp.left <= 0 {
			return false, Denied
		}
		want.otp.left--
	} else {
		if state != "consumed" || !empty {
			return false, Denied
		}
		want.otp = challenge{}
		want.sends = 0
		if t.binding.Channel == SMS {
			want.step, want.dest, want.smsOK = Mail, "", true
		} else {
			want.mailOK = true
			want.step = Profile
			if t.binding.Purpose == Login {
				want.step = PIN
			}
		}
	}
	if next != want {
		return false, Stale
	}
	return matched, nil
}

func (t *challengeTurn) save(ctx context.Context, tx *sql.Tx, key string, next Flow, d *Dispatch) (int64, error) {
	if t == nil || tx == nil || enrollmentOTPNil(ctx) || ctx.Err() != nil {
		return 0, Unavailable
	}
	if key != t.grant.Operation || next.req != t.old.req || next.owner != t.old.owner ||
		(t.grant.Action == "sendOTP") != (d != nil) {
		return 0, Denied
	}
	var xid string
	if tx.QueryRowContext(ctx, `SELECT pg_current_xact_id()::text`).Scan(&xid) != nil ||
		xid == "" || xid != t.claimTx || ctx.Err() != nil {
		return 0, Stale
	}
	// A successful check clears next.otp. Preserve the original deadline.
	expires := t.old.otp.expires
	var reply map[string]any
	if d != nil {
		dispatch := *d
		if err := t.issuance(next, dispatch); err != nil {
			return 0, err
		}
		expires = dispatch.Expires
		reply = map[string]any{"challenge_id": t.binding.ChallengeID, "expires_at": expires.UnixMilli(), "retry_at": dispatch.Retry.UnixMilli()}
	}
	until := t.grant.cutoff(reply, expires)
	start, err := t.grant.authorized(ctx, tx, until)
	if err != nil {
		return 0, err
	}
	if start.db.Before(t.at) {
		return 0, Expired
	}
	var denied bool
	if d != nil {
		err = t.vault.SaveIssued(ctx, tx, t.binding.FlowID, t.version, next, t.grant, t.at)
	} else {
		matched, checkErr := t.checked(ctx, tx, next)
		if checkErr != nil {
			return 0, checkErr
		}
		denied = !matched
		if matched {
			reply = map[string]any{"next": string(next.step), "revision": int64(t.version + 1)}
		}
		err = t.vault.Save(ctx, tx, t.binding.FlowID, t.version, next)
	}
	if err != nil {
		return 0, err
	}
	n, err := t.grant.Finish(ctx, tx, reply, denied)
	if err != nil || n != 1 {
		return 0, Unavailable
	}
	if err := requireCommitDeadline(ctx, tx, "authority.challenge_deadline"); err != nil {
		return 0, err
	}
	const q = `INSERT INTO authority.challenge_deadline(environment,claim_id,admitted_at,until_at)
 VALUES($1,$2,$3,$4)`
	res, err := tx.ExecContext(ctx, q, t.grant.Environment, t.grant.ClaimID, t.at, until)
	if err != nil || enrollmentOTPNil(res) || ctx.Err() != nil {
		return 0, Unavailable
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return 0, Stale
	}
	end, err := t.grant.authorized(ctx, tx, until)
	if err != nil {
		return 0, err
	}
	if end.db.Before(start.db) || !start.before(until) || !end.before(until) {
		return 0, Expired
	}
	return 1, nil
}
