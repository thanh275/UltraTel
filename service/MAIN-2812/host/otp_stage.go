package host

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"time"

	"ultratel.local/chat/internal/identity"
)

// OTPVerifier stages proofs only after independent Entry admission. Current
// must authorize the immutable operation body, flow, attempts, budget and consent.
// Key providers return independent disposable copies.
type OTPVerifier struct {
	DB                   *sql.DB
	Environment, Account string
	Google               GoogleSession
	Current              func(context.Context, string, identity.Binding) bool
	MailKey, ReplayKey   func(context.Context) ([]byte, error)
	Number               func(context.Context, identity.Binding) (string, error)
}

// Stage runs outside the caller's SQL transaction. A nil result means only
// that Flow.Check can consume the staged verdict.
func (v OTPVerifier) Stage(ctx context.Context, operation string, b identity.Binding, proof string) error {
	if ctx == nil || ctx.Err() != nil || v.DB == nil || v.Current == nil ||
		!originEnvironment.MatchString(v.Environment) || !identity.ValidOTPOperation("checkOTP", operation) ||
		b.FlowID == "" || b.Device == "" || b.DestinationRef == "" || b.ChallengeID == "" ||
		(b.Channel != identity.Mail && b.Channel != identity.SMS) {
		return identity.Unavailable
	}
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	live := func() bool { return ctx.Err() == nil && time.Now().Before(deadline) }
	current := func() bool { return live() && v.Current(ctx, operation, b) && live() }
	if !current() {
		return identity.Unavailable
	}

	var issued, expires time.Time
	var tag []byte
	err := v.DB.QueryRowContext(ctx, `SELECT issued_at, expires_at, tag
FROM otp.challenge
WHERE environment = $1 AND challenge_id = $2 AND flow_id = $3 AND device = $4
  AND destination_ref = $5 AND purpose = $6 AND channel = $7
  AND state = 'ready' AND issued_at <= clock_timestamp() AND expires_at > clock_timestamp()`,
		v.Environment, b.ChallengeID, b.FlowID, b.Device, b.DestinationRef, b.Purpose, b.Channel).Scan(&issued, &expires, &tag)
	if err != nil || !live() || issued.IsZero() || issued.After(time.Now()) ||
		!time.Now().Before(expires) || expires.After(issued.Add(10*time.Minute)) {
		return identity.Unavailable
	}

	var matched bool
	var replay []byte
	switch b.Channel {
	case identity.Mail:
		if v.MailKey == nil || len(tag) != sha256.Size {
			return identity.Unavailable
		}
		key, err := v.MailKey(ctx)
		defer clear(key)
		if err != nil || !live() {
			return identity.Unavailable
		}
		valid := sesCode.MatchString(proof)
		if !valid {
			proof = "000000"
		}
		candidate, err := mailTag(key, v.Environment, b, proof)
		if err != nil {
			return identity.Unavailable
		}
		matched = hmac.Equal(candidate, tag) && valid
	case identity.SMS:
		if v.Number == nil || v.ReplayKey == nil || tag != nil {
			return identity.Unavailable
		}
		phone, err := v.Number(ctx, b)
		if err != nil || !current() {
			return identity.Unavailable
		}
		uid, authTime, err := verifyPhone(ctx, v.Google, v.Environment, v.Account, b, phone, proof, issued, expires)
		if err != nil && err != identity.Denied {
			return identity.Unavailable
		}
		if err == nil {
			if !live() {
				return identity.Unavailable
			}
			key, err := v.ReplayKey(ctx)
			defer clear(key)
			if err != nil || !live() {
				return identity.Unavailable
			}
			replay, err = phoneReplayTag(key, v.Environment, v.Google.Project, uid, authTime)
			if err != nil {
				return identity.Unavailable
			}
			matched = true
		}
	}
	if !current() || !time.Now().Before(expires) {
		return identity.Unavailable
	}

	result, err := v.DB.ExecContext(ctx, `INSERT INTO otp.proof
  (environment, operation_id, challenge_id, matched, replay_tag)
SELECT c.environment, $11, c.challenge_id, $12, $13
FROM otp.challenge AS c
WHERE c.environment = $1 AND c.challenge_id = $2 AND c.flow_id = $3 AND c.device = $4
  AND c.destination_ref = $5 AND c.purpose = $6 AND c.channel = $7
  AND c.issued_at = $8 AND c.expires_at = $9 AND c.tag IS NOT DISTINCT FROM $10
  AND c.state = 'ready' AND c.issued_at <= clock_timestamp() AND c.expires_at > clock_timestamp()
  AND (c.channel <> 'email' OR NOT EXISTS (
    SELECT 1 FROM otp.suppressed AS s
    WHERE s.environment = c.environment AND s.destination_ref = c.destination_ref
  ))
FOR UPDATE OF c
ON CONFLICT DO NOTHING`,
		v.Environment, b.ChallengeID, b.FlowID, b.Device, b.DestinationRef, b.Purpose, b.Channel,
		issued, expires, tag, operation, matched, replay)
	if err != nil {
		return identity.Unavailable
	}
	n, err := result.RowsAffected()
	if err != nil || n != 1 {
		return identity.Unavailable
	}
	return nil
}
