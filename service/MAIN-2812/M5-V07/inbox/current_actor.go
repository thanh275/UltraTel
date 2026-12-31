package inbox

import (
	"context"
	"database/sql"
	"time"

	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
	"ultratel.local/chat/internal/m3flow"
)

// CurrentActor accepts only tickets from already-verified M2 signed sessions.
// Never pass a raw external ticket to the returned loader.
func CurrentActor(environment string) m3flow.LockSession {
	if !token.MatchString(environment) {
		return nil
	}
	return func(ctx context.Context, tx *sql.Tx, t devices.Ticket) (c.Actor, error) {
		var zero c.Actor
		if ctx == nil || ctx.Err() != nil || tx == nil {
			return zero, c.Unavailable
		}
		k := c.Key{ID: t.Scope.Account, Generation: t.Scope.Generation}
		store := sessionStore{environment: environment, ticket: t}
		if !store.subject(environment, k) {
			return zero, c.Denied
		}
		var revision, epoch int64
		if tx.QueryRowContext(ctx, `SELECT revision FROM d1.control WHERE singleton AND environment=$1 FOR SHARE`, environment).Scan(&revision) != nil || revision <= 0 || revision > 9007199254740991 {
			return zero, c.Unavailable
		}
		if tx.QueryRowContext(ctx, `SELECT epoch FROM d1.accounts WHERE id=$1 AND generation=$2 AND status='active' FOR SHARE`, k.ID, k.Generation).Scan(&epoch) != nil || epoch <= 0 {
			return zero, c.Denied
		}
		reg, issued, err := store.LockSession(ctx, tx, environment, k, t.Scope.Device)
		if err != nil || issued != epoch || ctx.Err() != nil {
			return zero, c.Denied
		}
		// Sample the database clock after all lock waits and check both deadlines
		// against the same instant while the principal and device remain locked.
		const current = `SELECT clock_timestamp(), valid_until, blocked_until
 FROM authority.device WHERE environment=$1 AND account_id=$2 AND generation=$3
 AND device_id=$4 AND pin_epoch=$5 AND device_epoch=$6 AND issued_epoch=$7
 AND NOT revoked AND NOT remote_locked AND unlocked`
		var at, deadline time.Time
		var blocked sql.NullTime
		if tx.QueryRowContext(ctx, current, environment, k.ID, k.Generation, t.Scope.Device, t.Scope.PinEpoch, t.Epoch, epoch).Scan(&at, &deadline, &blocked) != nil || at.IsZero() || !at.Before(deadline) || (blocked.Valid && at.Before(blocked.Time)) {
			return zero, c.Denied
		}
		a := c.Actor{Registry: reg.Copy(), Ticket: t, At: at.UTC()}
		if a.Authorize() != nil || ctx.Err() != nil {
			return zero, c.Denied
		}
		return a, nil
	}
}
