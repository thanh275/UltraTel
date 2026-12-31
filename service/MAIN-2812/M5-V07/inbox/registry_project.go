package inbox

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"sort"
	"time"

	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
)

func projectDeviceChanges(ctx context.Context, tx *sql.Tx, env string, old, next devices.Registry) error {
	o := old.Owner
	if ctx == nil || tx == nil || ctx.Err() != nil || !token.MatchString(env) ||
		!token.MatchString(o.ID) || o.Generation == 0 || o.PinEpoch == 0 || o.Revision == 0 ||
		o != next.Owner || old.EraseSet != next.EraseSet || old.Machines == nil ||
		next.Machines == nil || len(old.Machines) != len(next.Machines) {
		return c.Denied
	}
	const update = `UPDATE authority.device SET revision=$14,device_epoch=$15,
 remote_locked=$16,revoked=$17,unlocked=$18,
 session_digest=CASE WHEN $17 THEN NULL ELSE session_digest END
 WHERE environment=$1 AND account_id=$2 AND generation=$3 AND device_id=$4
 AND pin_epoch=$5 AND device_epoch=$6 AND revision=$7 AND platform=$8
 AND remote_locked=$9 AND revoked=$10 AND unlocked=$11
 AND session_digest IS NOT DISTINCT FROM $12::bytea AND failures=$13
 AND blocked_until IS NOT DISTINCT FROM $19::timestamptz AND isfinite(valid_until)`
	keys := make([]string, 0, len(old.Machines))
	for id := range old.Machines {
		keys = append(keys, id)
	}
	sort.Strings(keys)
	for _, id := range keys {
		a := old.Machines[id]
		b, ok := next.Machines[id]
		if !ok || !token.MatchString(id) || a.ID != id || b.ID != id {
			return c.Denied
		}
		if a == b {
			continue
		}
		if a.Session != b.Session || a.Info.Platform != b.Info.Platform ||
			a.Attempts != b.Attempts || !a.Attempts.For(old.Scope(id)) ||
			a.Revision == 0 || b.Revision == 0 || b.Revision != a.Revision+1 {
			return c.Denied
		}
		if b.Epoch == a.Epoch {
			info := a.Info
			info.Name = b.Info.Name
			if a.Session == "" || a.Revoked || b.Info != info || b.Remote != a.Remote ||
				b.Revoked != a.Revoked || b.Unlocked != a.Unlocked {
				return c.Denied
			}
		} else {
			if b.Epoch == 0 || b.Epoch != a.Epoch+1 || b.Unlocked || b.Info != a.Info {
				return c.Denied
			}
			switch {
			case a.Revoked:
				// Releasing a lock never reactivates a revocation.
				// A pending failed retry can also be locked by another device.
				if !b.Revoked || a.Remote == b.Remote || !a.Remote && !a.PendingRetry() {
					return c.Denied
				}
			case b.Revoked:
				if a.Session == "" || b.Remote != a.Remote {
					return c.Denied
				}
			case a.Remote == b.Remote:
				return c.Denied
			}
		}
		// An empty session after cutover has a real, revoked SQL row.
		// Its exact release is checked above and must pass the same SQL CAS.
		if a.Session == "" && !old.RetiredLock(a) && !a.PendingRetry() {
			if a.Revoked || a.Unlocked || a.Attempts.Failures == 0 {
				return c.Denied
			}
			continue
		}
		var digest []byte
		if !a.Revoked {
			sum := sha256.Sum256([]byte(a.Session))
			digest = sum[:]
		}
		var blocked any
		if !a.Attempts.Until.IsZero() {
			blocked = a.Attempts.Until.UTC().Truncate(time.Microsecond)
		}
		result, err := tx.ExecContext(ctx, update, env, o.ID, o.Generation, id,
			o.PinEpoch, a.Epoch, a.Revision, string(a.Info.Platform), a.Remote, a.Revoked,
			a.Unlocked, digest, a.Attempts.Failures, b.Revision, b.Epoch, b.Remote, b.Revoked, b.Unlocked, blocked)
		if err != nil {
			return c.Denied
		}
		if n, err := result.RowsAffected(); err != nil || n != 1 {
			return c.Denied
		}
	}
	if ctx.Err() != nil {
		return c.Denied
	}
	return nil
}
