package identity

import (
	"context"
	"database/sql"
	"time"
)

// MatchesEdit checks the private flow against the original unlock-only grant.
// The spent challenge binding stays in the sealed edit record after a match.
func (f Flow) MatchesEdit(g Grant, r Request, b Binding) bool {
	if !validFlowRecord(r.FlowID, f) || f.req != r || f.owner != g.Owner || g.Device != r.Device || g.FlowID != r.FlowID ||
		g.Session != f.session || g.Session == "" || g.Epoch != f.grantEpoch || g.Epoch == 0 || g.Purpose != r.Purpose || g.Until != r.Until ||
		b.FlowID != r.FlowID || b.Device != r.Device || b.Purpose != r.Purpose || !entryRef.MatchString(b.ChallengeID) ||
		!validEditIssue(r.Purpose, b.Channel) || b.DestinationRef != f.dest {
		return false
	}
	switch r.Purpose {
	case Phone:
		if (!r.Platform.Mobile() && !r.Platform.Desktop()) || g.Target != f.dest || g.Target == g.Owner.PhoneRef {
			return false
		}
	case Email:
		if g.Target != f.dest || g.Target == g.Owner.MailRef {
			return false
		}
	case OpenPIN, ErasePIN:
		if g.Target != "" || f.dest != g.Owner.MailRef {
			return false
		}
	default:
		return false
	}
	if f.step == Edit || f.step == Done {
		return f.otp == (challenge{}) && f.sends == 0
	}
	return f.step == b.Channel && f.sends > 0 && f.otp.binding == b
}

func (f Flow) EditDispatch(b Binding, checking bool) (Dispatch, error) {
	if !validEditIssue(b.Purpose, b.Channel) || f.step != b.Channel || f.otp.binding != b || f.otp.expires.IsZero() ||
		f.otp.retry.IsZero() || checking && f.otp.left < 1 {
		return Dispatch{}, Stale
	}
	return Dispatch{b, f.otp.expires, f.otp.retry}, nil
}

// ValidateEditOTP verifies the result of one capability invocation. The vault
// will bind the original reservation to the pending claim in SaveIssued.
func (g EntryGrant) ValidateEditOTP(ctx context.Context, tx *sql.Tx, at time.Time, old, next Flow, b Binding, limits Limits, d *Dispatch, matched bool) error {
	r := old.req
	if g.Device != b.Device || b.Device != r.Device || r.FlowID != b.FlowID || b.Purpose != r.Purpose ||
		!ValidOTPOperation(g.Action, g.Operation) || !validEditIssue(b.Purpose, b.Channel) ||
		b.Channel != old.step || b.DestinationRef != old.dest || at.IsZero() || at != flowUTC(at) ||
		(g.Action != "sendOTP" || !g.FlowUntil.IsZero()) && !g.FlowUntil.Equal(r.Until) ||
		!old.valid(at) || !validFlowRecord(b.FlowID, next) || !advancesFlow(at, old, next) {
		return Denied
	}
	if err := g.Check(ctx, tx); err != nil {
		return err
	}
	if err := g.lockOwner(ctx, tx, old.owner); err != nil {
		return err
	}
	if g.Action == "beginEdit" || g.Action == "sendOTP" {
		if matched || d == nil || d.Scope != b || (g.Action == "beginEdit") != (old.sends == 0) ||
			limits.Lifetime <= 0 || limits.Cooldown <= 0 || limits.MaxAttempts <= 0 || old.sends >= limits.MaxSends ||
			!matchesFlowIssue(at, old, next) {
			return Denied
		}
		until := at.Add(limits.Lifetime)
		if r.Until.Before(until) {
			until = r.Until
		}
		want := challenge{b, until, at.Add(limits.Cooldown), limits.MaxAttempts}
		if next.otp != want || d.Expires != want.expires || d.Retry != want.retry {
			return Stale
		}
		return nil
	}
	if g.Action != "checkOTP" || d != nil || old.otp.binding != b || old.otp.left < 1 ||
		matched != (next.step == Edit) || !matched && (next.step != b.Channel || old.otp.left-1 != next.otp.left) {
		return Denied
	}
	// Host OTPProof updates the proof even on a miss. A match also updates
	// the challenge. The proof update already holds its lock through commit.
	// Its xmin must still identify the exact current transaction.
	const q = `SELECT c.state,c.expires_at,c.retry_at,p.matched,c.tag IS NULL
 FROM otp.challenge c JOIN otp.proof p ON p.environment=c.environment AND p.challenge_id=c.challenge_id
 WHERE ` + challengeScope + ` AND p.operation_id=$8 AND p.consumed_at IS NOT NULL
 AND c.issued_at<=p.staged_at AND p.consumed_at>=p.staged_at AND p.consumed_at>=$9
 AND p.consumed_at<=clock_timestamp() AND p.xmin=pg_current_xact_id()::xid
 AND (NOT p.matched OR c.xmin=pg_current_xact_id()::xid)
 AND (p.replay_tag IS NOT NULL)=(c.channel='sms' AND p.matched)
 AND c.expires_at>clock_timestamp() FOR UPDATE OF c`
	var state string
	var expires, retry time.Time
	var verified, empty bool
	args := append(challengeArgs(g.Environment, b), g.Operation, at)
	if tx.QueryRowContext(ctx, q, args...).Scan(&state, &expires, &retry, &verified, &empty) != nil || ctx.Err() != nil {
		return Unavailable
	}
	if verified != matched || !expires.Equal(old.otp.expires) || !retry.Equal(old.otp.retry) ||
		matched && (state != "consumed" || !empty) || !matched && (state != "ready" || empty != (b.Channel == SMS)) {
		return Denied
	}
	return nil
}
