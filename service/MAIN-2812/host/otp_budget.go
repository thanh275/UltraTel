package host

import (
	"context"
	"database/sql"
	"regexp"
	"time"

	"ultratel.local/chat/internal/identity"
)

// OTPBudget reserves under caller-held claim locks. The caller must roll back on error.
type OTPBudget struct {
	Context                   context.Context
	Tx                        *sql.Tx
	Environment, Operation    string
	Expected                  identity.Binding
	Current                   func(context.Context, identity.Binding) bool
	PerDevice, PerDestination int
	At                        time.Time
}

var _ identity.Budget = (*OTPBudget)(nil)

var otpBudgetID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,96}$`)

func (s *OTPBudget) Reserve(d identity.Dispatch) error {
	if s == nil || s.Context == nil || s.Context.Err() != nil || s.Tx == nil || s.Current == nil ||
		!originEnvironment.MatchString(s.Environment) || s.PerDevice <= 0 || s.PerDestination <= 0 ||
		s.At.IsZero() || !d.Expires.After(s.At) || d.Expires.After(s.At.Add(10*time.Minute)) ||
		!d.Retry.After(s.At) || d.Scope != s.Expected {
		return identity.Unavailable
	}
	ctx, b := s.Context, d.Scope
	for _, id := range []string{s.Operation, b.ChallengeID, b.FlowID, b.Device, b.DestinationRef} {
		if !otpBudgetID.MatchString(id) {
			return identity.Unavailable
		}
	}
	switch b.Channel {
	case identity.SMS:
		if b.Purpose != identity.Signup && b.Purpose != identity.Replace && b.Purpose != identity.Phone {
			return identity.Unavailable
		}
	case identity.Mail:
		switch b.Purpose {
		case identity.Signup, identity.Replace, identity.Login, identity.Email, identity.OpenPIN, identity.ErasePIN:
		default:
			return identity.Unavailable
		}
	default:
		return identity.Unavailable
	}
	current := func() bool { return ctx.Err() == nil && s.Current(ctx, b) && ctx.Err() == nil }
	if !current() {
		return identity.Unavailable
	}

	var serializable bool
	var now time.Time
	err := s.Tx.QueryRowContext(ctx, `SELECT current_setting('transaction_isolation') = 'serializable', clock_timestamp()`).Scan(&serializable, &now)
	if err != nil || !serializable || s.At.After(now) || now.Sub(s.At) > 5*time.Second || !d.Expires.After(now) {
		return identity.Unavailable
	}

	var devices, destinations int64
	var cooldown, suppressed bool
	err = s.Tx.QueryRowContext(ctx, `SELECT
  count(*) FILTER (WHERE device = $3 AND issued_at >= now() - INTERVAL '1 hour'),
  count(*) FILTER (WHERE destination_ref = $4 AND issued_at >= now() - INTERVAL '1 hour'),
  count(*) FILTER (WHERE retry_at > now()) > 0,
  $2 = 'email' AND EXISTS (SELECT 1 FROM otp.suppressed WHERE environment = $1 AND destination_ref = $4)
FROM otp.challenge
WHERE environment = $1 AND channel = $2 AND (device = $3 OR destination_ref = $4)
  AND (issued_at >= now() - INTERVAL '1 hour' OR retry_at > now())`,
		s.Environment, b.Channel, b.Device, b.DestinationRef).Scan(&devices, &destinations, &cooldown, &suppressed)
	if err != nil || ctx.Err() != nil {
		return identity.Unavailable
	}
	if cooldown || suppressed || devices >= int64(s.PerDevice) || destinations >= int64(s.PerDestination) {
		return identity.Limited
	}
	if !current() {
		return identity.Unavailable
	}

	result, err := s.Tx.ExecContext(ctx, `UPDATE otp.challenge SET state = 'retired', tag = NULL
WHERE environment = $1 AND flow_id = $2 AND device = $3 AND purpose = $4
  AND state IN ('queued','sending','ready')`, s.Environment, b.FlowID, b.Device, b.Purpose)
	if err != nil {
		return identity.Unavailable
	}
	n, err := result.RowsAffected()
	if err != nil || n < 0 || n > 1 || !current() {
		return identity.Unavailable
	}

	result, err = s.Tx.ExecContext(ctx, `INSERT INTO otp.challenge
  (environment, challenge_id, flow_id, device, destination_ref, purpose, channel, issue_op,
   issued_at, expires_at, retry_at, state)
SELECT $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, 'queued'
WHERE $10::timestamptz > clock_timestamp()
  AND $9::timestamptz >= clock_timestamp() - INTERVAL '5 seconds'`,
		s.Environment, b.ChallengeID, b.FlowID, b.Device, b.DestinationRef, b.Purpose, b.Channel,
		s.Operation, s.At, d.Expires, d.Retry)
	if err != nil {
		return identity.Unavailable
	}
	n, err = result.RowsAffected()
	if err != nil || n != 1 || !current() {
		return identity.Unavailable
	}
	return nil
}
