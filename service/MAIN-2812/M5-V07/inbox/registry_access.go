package inbox

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"math"
	"time"
	"ultratel.local/chat/internal/access"
	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
)

// The caller authenticates the operation and locks and checks the canonical
// owner and device rows before and after this projection.
func writeAccessRow(ctx context.Context, tx *sql.Tx, env string, scope access.Scope, old, next devices.Device, issued devices.Ticket, deadline time.Time, history bool) error {
	if ctx == nil || ctx.Err() != nil || tx == nil || !token.MatchString(env) || !scope.Valid() || !token.MatchString(scope.Account) || !token.MatchString(scope.Device) || scope.Generation > math.MaxInt64 || scope.PinEpoch > math.MaxInt64 {
		return c.Denied
	}
	valid := func(d devices.Device) bool {
		return d.ID == scope.Device && d.Revision > 0 && d.Revision <= math.MaxInt64 && d.Epoch <= math.MaxInt64 && d.Attempts.Failures <= math.MaxInt64 && d.Attempts.For(scope) && (d.Info.Platform.Mobile() || d.Info.Platform.Desktop())
	}
	absent := old == (devices.Device{})
	if !valid(next) || (!absent && !valid(old)) {
		return c.Denied
	}
	if old == next {
		return nil
	}
	pending := func(d devices.Device) bool {
		return d.PendingRestart(scope) || !d.Revoked && d.Session == "" && !d.Unlocked && d.Attempts.Failures > 0
	}
	if next.Revoked && !old.Revoked || next.Remote != old.Remote || (!absent && !pending(old) && (old.Epoch == 0 || (!old.Revoked && old.Session == ""))) {
		return c.Denied
	}
	exec := func(query string, args ...any) error {
		result, err := tx.ExecContext(ctx, query, args...)
		if err != nil || ctx.Err() != nil {
			return c.Unavailable
		}
		n, err := result.RowsAffected()
		if err != nil {
			return c.Unavailable
		}
		if n != 1 {
			return c.Stale
		}
		return nil
	}
	// A fresh denial can only lock the previous row and advance counters.
	// Never replace the digest, extend the old deadline or renew a handle.
	// Revoked retries retain a NULL digest and remain locked and revoked.
	if next.Revoked || history {
		want := old
		want.Attempts = next.Attempts
		want.Unlocked = false
		if old.Remote || next != want || history && next.Revoked ||
			next.Revoked && (old.Unlocked || !next.PendingRetry()) || history && old.Session == "" ||
			old.Attempts.Failures >= math.MaxInt64 || next.Attempts.Failures != old.Attempts.Failures+1 ||
			issued != (devices.Ticket{}) || !deadline.IsZero() {
			return c.Denied
		}
		var digest any
		if history {
			sum := sha256.Sum256([]byte(old.Session))
			digest = sum[:]
		}
		var prior, until any
		if !old.Attempts.Until.IsZero() {
			prior = old.Attempts.Until.UTC().Truncate(time.Microsecond)
		}
		if !next.Attempts.Until.IsZero() {
			until = next.Attempts.Until.UTC().Truncate(time.Microsecond)
		}
		const record = `UPDATE authority.device d SET failures=$11,blocked_until=$12,unlocked=false
 FROM d1.accounts a WHERE d.environment=$1 AND d.account_id=$2 AND d.generation=$3 AND d.device_id=$4
 AND d.pin_epoch=$5 AND d.device_epoch=$6 AND d.revision=$7 AND d.platform=$8
 AND d.failures=$9 AND d.blocked_until IS NOT DISTINCT FROM $10::timestamptz
 AND (d.blocked_until IS NULL OR d.blocked_until<=clock_timestamp())
 AND d.revoked=$13 AND d.session_digest IS NOT DISTINCT FROM $14::bytea AND d.unlocked=$15
 AND NOT d.remote_locked AND isfinite(d.valid_until)
 AND a.id=d.account_id AND a.generation=d.generation AND a.status='active' AND a.epoch=d.issued_epoch`
		return exec(record, env, scope.Account, scope.Generation, scope.Device, scope.PinEpoch, old.Epoch, old.Revision,
			string(old.Info.Platform), old.Attempts.Failures, prior, next.Attempts.Failures, until, old.Revoked, digest, old.Unlocked)
	}
	if next.Session == "" {
		if next.PendingRestart(scope) && (!absent || issued != (devices.Ticket{}) || !deadline.IsZero()) {
			return c.Denied
		}
		if !pending(next) {
			return c.Denied
		}
		if absent || pending(old) {
			return nil
		}
		return c.Denied
	}
	fresh := next.Session != old.Session
	if next.Epoch == 0 || (next.Remote && next.Unlocked) {
		return c.Denied
	}
	if fresh {
		if issued.Scope != scope || issued.Epoch != next.Epoch || issued.Session != next.Session || !next.Unlocked || next.Remote || deadline.IsZero() {
			return c.Denied
		}
	} else if old.Revoked || next.Info.Platform != old.Info.Platform {
		return c.Denied
	}
	var blocked any
	if !next.Attempts.Until.IsZero() {
		blocked = next.Attempts.Until.UTC().Truncate(time.Microsecond)
	}
	digest := sha256.Sum256([]byte(next.Session))
	if absent || pending(old) {
		const insert = `INSERT INTO authority.device(environment,account_id,generation,device_id,pin_epoch,device_epoch,revision,platform,session_digest,issued_epoch,remote_locked,revoked,unlocked,failures,blocked_until,valid_until)
 SELECT $1,a.id,a.generation,$4,$5,$6,$7,$8,$9,a.epoch,false,false,true,$10,$11,$12
 FROM d1.accounts a WHERE a.id=$2 AND a.generation=$3 AND a.status='active' AND $12::timestamptz>clock_timestamp()`
		return exec(insert, env, scope.Account, scope.Generation, scope.Device, scope.PinEpoch, next.Epoch, next.Revision, string(next.Info.Platform), digest[:], next.Attempts.Failures, blocked, deadline.UTC())
	}
	var previous any
	if !old.Revoked {
		sum := sha256.Sum256([]byte(old.Session))
		previous = sum[:]
	}
	const update = `UPDATE authority.device AS d SET device_epoch=$6,revision=$7,unlocked=$8,failures=$9,blocked_until=$10`
	const match = ` FROM d1.accounts a
 WHERE d.environment=$1 AND d.account_id=$2 AND d.generation=$3 AND d.device_id=$4 AND d.pin_epoch=$5
 AND d.device_epoch=$11 AND d.revision=$12 AND d.session_digest IS NOT DISTINCT FROM $13::bytea
 AND d.revoked=$14 AND d.remote_locked=$15 AND d.platform=$16
 AND a.id=d.account_id AND a.generation=d.generation AND a.status='active' AND a.epoch=d.issued_epoch`
	args := []any{env, scope.Account, scope.Generation, scope.Device, scope.PinEpoch, next.Epoch, next.Revision, next.Unlocked, next.Attempts.Failures, blocked, old.Epoch, old.Revision, previous, old.Revoked, old.Remote, string(old.Info.Platform)}
	if fresh {
		const admit = `,session_digest=$17,platform=$18,revoked=false,valid_until=$19`
		return exec(update+admit+match+` AND $19::timestamptz>clock_timestamp()`, append(args, digest[:], string(next.Info.Platform), deadline.UTC())...)
	}
	return exec(update+match+` AND d.valid_until>clock_timestamp()`, args...)
}
