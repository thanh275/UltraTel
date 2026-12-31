package inbox

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"time"

	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
)

// matchRegistry verifies the projection only. Authorization remains per session.
func matchRegistry(ctx context.Context, tx *sql.Tx, env string, reg devices.Registry) error {
	if ctx == nil || ctx.Err() != nil || tx == nil {
		return c.Unavailable
	}
	o := reg.Owner
	if !token.MatchString(env) || !token.MatchString(o.ID) || o.Generation == 0 || o.PinEpoch == 0 || o.Revision == 0 || reg.Machines == nil {
		return c.Denied
	}
	expected := make(map[string][sha256.Size]byte)
	sessions := make(map[[sha256.Size]byte]struct{})
	for id, m := range reg.Machines {
		if ctx.Err() != nil {
			return c.Unavailable
		}
		if !token.MatchString(id) || m.ID != id || m.Revision == 0 || !m.Attempts.For(reg.Scope(id)) || (!m.Info.Platform.Mobile() && !m.Info.Platform.Desktop()) {
			return c.Denied
		}
		if m.Session == "" && !m.Revoked {
			// Neither pending PIN failures nor the first verified erase
			// observation may have a session projection.
			if m.Unlocked || m.Attempts.Failures == 0 && !(reg.EraseSet && m.PendingRestart(reg.Scope(id))) {
				return c.Denied
			}
			continue
		}
		if m.Epoch == 0 || (m.Unlocked && (m.Remote || m.Revoked)) {
			return c.Denied
		}
		var digest [sha256.Size]byte
		if m.Session != "" {
			digest = sha256.Sum256([]byte(m.Session))
			if _, duplicate := sessions[digest]; duplicate {
				return c.Denied
			}
			sessions[digest] = struct{}{}
		}
		expected[id] = digest
	}
	var control, epoch int64
	if tx.QueryRowContext(ctx, `SELECT revision FROM d1.control WHERE singleton AND environment=$1 FOR SHARE`, env).Scan(&control) != nil || control <= 0 || control > 9007199254740991 {
		return c.Unavailable
	}
	if tx.QueryRowContext(ctx, `SELECT epoch FROM d1.accounts WHERE id=$1 AND generation=$2 AND status='active' FOR SHARE`, o.ID, o.Generation).Scan(&epoch) != nil || epoch <= 0 {
		return c.Denied
	}
	const principal = `SELECT p.pin_epoch,p.revision FROM authority.principal p
 WHERE p.environment=$1 AND p.account_id=$2 AND p.generation=$3 AND NOT EXISTS
 (SELECT FROM authority.retired r WHERE r.environment=p.environment AND r.account_id=p.account_id AND r.generation=p.generation) FOR SHARE OF p`
	var pin, revision uint64
	if tx.QueryRowContext(ctx, principal, env, o.ID, o.Generation).Scan(&pin, &revision) != nil || pin != o.PinEpoch || revision != o.Revision {
		return c.Denied
	}
	const projection = `SELECT device_id,platform,device_epoch,pin_epoch,issued_epoch,revision,
 remote_locked,revoked,unlocked,failures,blocked_until,isfinite(valid_until),session_digest,session_digest IS NULL
 FROM authority.device WHERE environment=$1 AND account_id=$2 AND generation=$3
 ORDER BY device_id FOR SHARE`
	rows, err := tx.QueryContext(ctx, projection, env, o.ID, o.Generation)
	if err != nil {
		return c.Unavailable
	}
	defer rows.Close()
	for rows.Next() {
		var id, platform string
		var deviceEpoch, pinEpoch, rev, failures uint64
		var issued int64
		var remote, revoked, unlocked, finite, digestNull bool
		var blocked sql.NullTime
		var digest []byte
		if rows.Scan(&id, &platform, &deviceEpoch, &pinEpoch, &issued, &rev, &remote, &revoked, &unlocked, &failures, &blocked, &finite, &digest, &digestNull) != nil {
			return c.Unavailable
		}
		want, ok := expected[id]
		if !ok || !finite || issued != epoch || pinEpoch != o.PinEpoch {
			return c.Denied
		}
		delete(expected, id)
		m := reg.Machines[id]
		if platform != string(m.Info.Platform) || deviceEpoch != m.Epoch || rev != m.Revision || remote != m.Remote || revoked != m.Revoked || unlocked != m.Unlocked || failures != m.Attempts.Failures {
			return c.Denied
		}
		until := m.Attempts.Until
		if blocked.Valid != !until.IsZero() || (blocked.Valid && !blocked.Time.UTC().Truncate(time.Microsecond).Equal(until.UTC().Truncate(time.Microsecond))) {
			return c.Denied
		}
		if revoked {
			if !digestNull || digest != nil {
				return c.Denied
			}
		} else if digestNull || subtle.ConstantTimeCompare(digest, want[:]) != 1 {
			return c.Denied
		}
	}
	if rows.Close() != nil || rows.Err() != nil || ctx.Err() != nil {
		return c.Unavailable
	}
	if len(expected) != 0 {
		return c.Denied
	}
	return nil
}
