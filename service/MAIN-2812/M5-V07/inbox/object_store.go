package inbox

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"time"

	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
	"ultratel.local/chat/internal/identity"
)

// ObjectSessionProbe is an additional liveness check, never an admission
// decision. CurrentActor still locks the exact ticket inside every effect.
// LibraryHost invokes this probe while its caller holds D1 and device locks.
// A plain MVCC read avoids waiting for that same transaction.
func ObjectSessionProbe(primary *sql.DB, environment string) func(context.Context, devices.Ticket) bool {
	if primary == nil || !token.MatchString(environment) {
		return nil
	}
	return func(ctx context.Context, t devices.Ticket) bool {
		k := c.Key{ID: t.Scope.Account, Generation: t.Scope.Generation}
		store := sessionStore{environment: environment, ticket: t}
		if missingReceiver(ctx) || ctx.Err() != nil || !store.subject(environment, k) {
			return false
		}
		call, cancel := context.WithTimeout(ctx, time.Second)
		defer cancel()
		const query = `SELECT d.session_digest,d.platform,d.valid_until,clock_timestamp()
 FROM authority.device d JOIN authority.principal p
 ON p.environment=d.environment AND p.account_id=d.account_id AND p.generation=d.generation AND p.pin_epoch=d.pin_epoch
 JOIN d1.accounts a ON a.id=d.account_id AND a.generation=d.generation AND a.epoch=d.issued_epoch
 JOIN d1.control ctl ON ctl.singleton AND ctl.environment=d.environment AND ctl.revision BETWEEN 1 AND 9007199254740991
 WHERE d.environment=$1 AND d.account_id=$2 AND d.generation=$3 AND d.device_id=$4 AND d.pin_epoch=$5
 AND d.device_epoch=$6 AND d.revision>0 AND p.revision>0 AND a.status='active' AND a.epoch>0
 AND d.unlocked AND NOT d.revoked AND NOT d.remote_locked
 AND (d.blocked_until IS NULL OR d.blocked_until<=clock_timestamp())
 AND NOT EXISTS (SELECT FROM authority.retired r WHERE r.environment=p.environment AND r.account_id=p.account_id AND r.generation=p.generation)`
		var digest []byte
		var platform string
		var until, at time.Time
		if primary.QueryRowContext(call, query, environment, k.ID, k.Generation, t.Scope.Device, t.Scope.PinEpoch, t.Epoch).
			Scan(&digest, &platform, &until, &at) != nil {
			return false
		}
		expected := sha256.Sum256([]byte(t.Session))
		kind := identity.Platform(platform)
		return !at.IsZero() && until.After(at) && (kind.Mobile() || kind.Desktop()) && subtle.ConstantTimeCompare(digest, expected[:]) == 1 && call.Err() == nil
	}
}
