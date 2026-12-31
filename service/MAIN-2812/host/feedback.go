package host

import (
	"context"
	"database/sql"
	"time"

	"ultratel.local/chat/internal/identity"
)

// SuppressMail accepts trusted internal delivery only. authenticate must verify
// the SES event's authenticity, source, account, ap-southeast-1 region and
// configuration set, then bind a permanent bounce or complaint to the exact
// recipient in env and return the authenticated observation time.
func SuppressMail(ctx context.Context, db *sql.DB, env, eventRef string, authenticate func(context.Context, string, string) (destinationRef, reason string, observed time.Time, err error)) error {
	if ctx == nil || ctx.Err() != nil || db == nil || authenticate == nil ||
		!originEnvironment.MatchString(env) || !otpBudgetID.MatchString(eventRef) {
		return identity.Unavailable
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	destinationRef, reason, observed, err := authenticate(ctx, env, eventRef)
	if err != nil || ctx.Err() != nil || !otpBudgetID.MatchString(destinationRef) ||
		(reason != "bounce" && reason != "complaint") || observed.IsZero() || observed.After(time.Now()) {
		return identity.Unavailable
	}

	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return identity.Unavailable
	}
	defer tx.Rollback()

	result, err := tx.ExecContext(ctx, `INSERT INTO otp.suppressed AS s
  (environment, destination_ref, reason, observed_at)
SELECT $1, $2, $3, $4::timestamptz
WHERE $4::timestamptz <= clock_timestamp()
ON CONFLICT (environment, destination_ref) DO UPDATE SET
  reason = CASE WHEN s.reason = 'complaint' THEN s.reason ELSE EXCLUDED.reason END,
  observed_at = GREATEST(s.observed_at, EXCLUDED.observed_at)`, env, destinationRef, reason, observed)
	if err != nil {
		return identity.Unavailable
	}
	n, err := result.RowsAffected()
	if err != nil || n != 1 || ctx.Err() != nil {
		return identity.Unavailable
	}

	_, err = tx.ExecContext(ctx, `UPDATE otp.challenge SET state = 'retired', tag = NULL
WHERE environment = $1 AND destination_ref = $2 AND channel = 'email'
  AND state IN ('queued','sending','ready')`, env, destinationRef)
	if err != nil || ctx.Err() != nil || tx.Commit() != nil {
		return identity.Unavailable
	}
	return nil
}
