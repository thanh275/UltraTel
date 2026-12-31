package host

import (
	"context"
	"database/sql"

	"ultratel.local/chat/internal/identity"
)

type OTPProof struct {
	Context                context.Context
	Tx                     *sql.Tx
	Environment, Operation string
	Expected               identity.Binding
	Current                func(context.Context, identity.Binding) bool
}

var _ identity.OTPAuthority = (*OTPProof)(nil)

func (p *OTPProof) VerifyOnce(b identity.Binding) (bool, error) {
	if p == nil || p.Context == nil || p.Tx == nil || p.Current == nil ||
		!originEnvironment.MatchString(p.Environment) || !identity.ValidOTPOperation("checkOTP", p.Operation) || p.Expected != b ||
		b.FlowID == "" || b.Device == "" || b.DestinationRef == "" || b.ChallengeID == "" ||
		b.Purpose == "" || (b.Channel != identity.SMS && b.Channel != identity.Mail) {
		return false, identity.Unavailable
	}
	ctx, tx := p.Context, p.Tx
	current := func() bool {
		return ctx.Err() == nil && p.Current(ctx, b) && ctx.Err() == nil
	}
	if !current() {
		return false, identity.Unavailable
	}
	args := []any{p.Environment, b.ChallengeID, b.FlowID, b.Device, b.DestinationRef, b.Purpose, b.Channel, p.Operation}
	var matched bool
	err := tx.QueryRowContext(ctx, `SELECT pr.matched
FROM otp.challenge AS c
JOIN otp.proof AS pr ON pr.environment = c.environment AND pr.challenge_id = c.challenge_id
WHERE c.environment = $1 AND c.challenge_id = $2 AND c.flow_id = $3 AND c.device = $4
  AND c.destination_ref = $5 AND c.purpose = $6 AND c.channel = $7 AND pr.operation_id = $8
  AND current_setting('transaction_isolation') = 'serializable'
  AND c.state = 'ready' AND c.issued_at <= pr.staged_at AND pr.staged_at <= clock_timestamp()
  AND c.expires_at > clock_timestamp() AND pr.consumed_at IS NULL
  AND (c.channel <> 'email' OR c.tag IS NOT NULL)
  AND (pr.replay_tag IS NOT NULL) = (c.channel = 'sms' AND pr.matched)
FOR UPDATE OF c, pr NOWAIT`, args...).Scan(&matched)
	if err != nil || !current() {
		return false, identity.Unavailable
	}

	result, err := tx.ExecContext(ctx, `UPDATE otp.proof AS pr SET consumed_at = clock_timestamp()
FROM otp.challenge AS c
WHERE c.environment = $1 AND c.challenge_id = $2 AND c.flow_id = $3 AND c.device = $4
  AND c.destination_ref = $5 AND c.purpose = $6 AND c.channel = $7
  AND pr.environment = c.environment AND pr.challenge_id = c.challenge_id
  AND pr.operation_id = $8 AND pr.consumed_at IS NULL
  AND c.state = 'ready' AND c.issued_at <= pr.staged_at AND pr.staged_at <= clock_timestamp()
  AND c.expires_at > clock_timestamp()`, args...)
	if err != nil {
		return false, identity.Unavailable
	}
	n, err := result.RowsAffected()
	if err != nil || n != 1 || !current() {
		return false, identity.Unavailable
	}
	if !matched {
		return false, nil
	}

	result, err = tx.ExecContext(ctx, `UPDATE otp.challenge SET state = 'consumed', tag = NULL
WHERE environment = $1 AND challenge_id = $2 AND flow_id = $3 AND device = $4
  AND destination_ref = $5 AND purpose = $6 AND channel = $7
  AND state = 'ready' AND issued_at <= clock_timestamp() AND expires_at > clock_timestamp()`, args[:7]...)
	if err != nil {
		return false, identity.Unavailable
	}
	n, err = result.RowsAffected()
	if err != nil || n != 1 || !current() {
		return false, identity.Unavailable
	}
	return true, nil
}
