package inbox

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"time"

	"ultratel.local/chat/internal/access"
	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
	"ultratel.local/chat/internal/identity"
	"ultratel.local/chat/internal/m3flow"
)

// NoticeActor is strictly for server-side alerts.PlanDelivery/DispatchAlert
// with an already-authenticated ticket. Never accept external tickets or use
// this loader for general access. Preserve the PIN lock for Actor.Authorize.
func NoticeActor(environment string) m3flow.LockSession {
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
		const account = `SELECT a.epoch FROM d1.accounts a JOIN d1.control d ON d.singleton AND d.environment=$1
 WHERE a.id=$2 AND a.generation=$3 AND a.status='active' FOR SHARE OF a`
		if tx.QueryRowContext(ctx, account, environment, k.ID, k.Generation).Scan(&epoch) != nil || epoch <= 0 {
			return zero, c.Denied
		}
		const owner = `SELECT p.account_id,p.generation,p.pin_epoch,p.revision FROM authority.principal p
 WHERE p.environment=$1 AND p.account_id=$2 AND p.generation=$3 AND NOT EXISTS
 (SELECT FROM authority.retired r WHERE r.environment=p.environment AND r.account_id=p.account_id AND r.generation=p.generation) FOR SHARE OF p`
		var reg devices.Registry
		o := &reg.Owner
		if tx.QueryRowContext(ctx, owner, environment, k.ID, k.Generation).Scan(&o.ID, &o.Generation, &o.PinEpoch, &o.Revision) != nil || o.ID != k.ID || o.Generation != k.Generation || o.PinEpoch != t.Scope.PinEpoch || o.Revision == 0 {
			return zero, c.Denied
		}
		const lookup = `SELECT device_id,device_epoch,revision,issued_epoch,session_digest,remote_locked,revoked,unlocked,failures,blocked_until,platform
 FROM authority.device WHERE environment=$1 AND account_id=$2 AND generation=$3 AND device_id=$4 AND pin_epoch=$5
 AND valid_until>clock_timestamp() AND (blocked_until IS NULL OR blocked_until<=clock_timestamp()) FOR SHARE`
		var m devices.Device
		var issued int64
		var digest []byte
		var until sql.NullTime
		var platform string
		if tx.QueryRowContext(ctx, lookup, environment, k.ID, k.Generation, t.Scope.Device, o.PinEpoch).Scan(&m.ID, &m.Epoch, &m.Revision, &issued, &digest, &m.Remote, &m.Revoked, &m.Unlocked, &m.Attempts.Failures, &until, &platform) != nil || issued != epoch || m.Revision == 0 || m.ID != t.Scope.Device || m.Epoch != t.Epoch || m.Remote || m.Revoked {
			return zero, c.Denied
		}
		m.Info.Platform = identity.Platform(platform)
		if !m.Info.Platform.Mobile() && !m.Info.Platform.Desktop() {
			return zero, c.Denied
		}
		expected := sha256.Sum256([]byte(t.Session))
		if subtle.ConstantTimeCompare(digest, expected[:]) != 1 || ctx.Err() != nil {
			return zero, c.Denied
		}
		m.Session = t.Session
		m.Attempts.Account = o.ID
		m.Attempts.Generation = o.Generation
		m.Attempts.Device = m.ID
		if until.Valid {
			m.Attempts.Until = until.Time
		}
		reg.Machines = map[string]devices.Device{m.ID: m}
		// Check both deadlines at one database instant after all lock waits.
		const current = `SELECT clock_timestamp(), valid_until, blocked_until
 FROM authority.device WHERE environment=$1 AND account_id=$2 AND generation=$3
 AND device_id=$4 AND pin_epoch=$5 AND device_epoch=$6 AND issued_epoch=$7
 AND NOT revoked AND NOT remote_locked`
		var at, deadline time.Time
		var blocked sql.NullTime
		if tx.QueryRowContext(ctx, current, environment, k.ID, k.Generation, t.Scope.Device, t.Scope.PinEpoch, t.Epoch, epoch).Scan(&at, &deadline, &blocked) != nil || at.IsZero() || !at.Before(deadline) || (blocked.Valid && at.Before(blocked.Time)) {
			return zero, c.Denied
		}
		a := c.Actor{Registry: reg.Copy(), Ticket: t, At: at.UTC()}
		state := a.Registry.State(t.Scope.Device)
		if !a.Registry.Current(t) || !a.Key().Valid() || state.Block(a.At) != access.Open || ctx.Err() != nil {
			return zero, c.Denied
		}
		return a, nil
	}
}
