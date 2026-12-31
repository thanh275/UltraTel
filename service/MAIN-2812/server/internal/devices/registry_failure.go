package devices

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"time"

	"ultratel.local/chat/internal/access"
	"ultratel.local/chat/internal/identity"
)

// PINFailureDDL follows PINAuthorityDDL. Keep this receipt for the lifetime
// of its spent proof. The classifier may insert and read, never update or
// delete. No raw proof, PIN, operation body or session is stored here.
const PINFailureDDL = `CREATE TABLE authority.applied_pin_failure (
 environment text NOT NULL, claim_id text NOT NULL, account_id text NOT NULL CHECK(account_id<>''),
 generation bigint NOT NULL CHECK(generation>0), pin_epoch bigint NOT NULL CHECK(pin_epoch>0),
 device text NOT NULL CHECK(device<>''), decided_at timestamptz NOT NULL CHECK(isfinite(decided_at)),
 target_version bigint NOT NULL CHECK(target_version>1), failures bigint NOT NULL CHECK(failures>0),
 PRIMARY KEY(environment,claim_id),
 FOREIGN KEY(environment,claim_id) REFERENCES authority.spent_pin(environment,claim_id)
);
REVOKE ALL ON TABLE authority.applied_pin_failure FROM PUBLIC;`

// PINProjectionDeadline matches the device projection of an already locked
// registry. This is an integrity check, never proof that a session is live.
// A new PIN flow can retain a previous session solely as device history.
// Its digest and finite expiry must survive a denial unchanged. A revoked
// projection has no digest, even if the encrypted registry retains one.
func PINProjectionDeadline(ctx context.Context, tx *sql.Tx, env string, s access.Scope, d Device) (time.Time, error) {
	if !registryContext(ctx) || ctx.Err() != nil || tx == nil || !registryRef.MatchString(env) ||
		!s.Valid() || d.ID != s.Device || !d.Attempts.For(s) || d.Epoch == 0 || d.Revision == 0 ||
		!d.Revoked && d.Session == "" || d.Unlocked && (d.Revoked || d.Remote) {
		return time.Time{}, identity.Denied
	}
	var digest, blocked any
	if !d.Revoked {
		sum := sha256.Sum256([]byte(d.Session))
		digest = sum[:]
	}
	if !d.Attempts.Until.IsZero() {
		blocked = d.Attempts.Until.UTC().Truncate(time.Microsecond)
	}
	const q = `SELECT d.valid_until FROM authority.device d
 JOIN d1.accounts a ON a.id=d.account_id AND a.generation=d.generation AND a.epoch=d.issued_epoch AND a.status='active'
 WHERE d.environment=$1 AND d.device_id=$2 AND d.account_id=$3 AND d.generation=$4 AND d.pin_epoch=$5 AND d.device_epoch=$6
 AND d.revision=$7 AND d.platform=$8 AND d.failures=$9 AND d.blocked_until IS NOT DISTINCT FROM $10::timestamptz
 AND d.remote_locked=$11 AND d.revoked=$12 AND d.unlocked=$13 AND d.session_digest IS NOT DISTINCT FROM $14::bytea
 AND isfinite(d.valid_until) AND current_setting('transaction_isolation')='serializable' FOR SHARE OF d`
	var expiry time.Time
	err := tx.QueryRowContext(ctx, q, env, s.Device, s.Account, s.Generation, s.PinEpoch, d.Epoch,
		d.Revision, string(d.Info.Platform), d.Attempts.Failures, blocked, d.Remote, d.Revoked, d.Unlocked, digest).Scan(&expiry)
	if err != nil || ctx.Err() != nil || expiry.IsZero() {
		return time.Time{}, identity.Stale
	}
	return expiry.UTC(), nil
}

// PendingRetry is a failed login on an already revoked installation.
// Keep the encrypted historical session so it cannot be reused. Only a
// later independent admission can grant a new session and clear revocation.
func (d Device) PendingRetry() bool {
	return d.Attempts.RevokedFailureAt > 0 && d.Attempts.RevokedFailureAt <= 253402300799999999 &&
		!time.UnixMicro(d.Attempts.RevokedFailureAt).Before(d.Info.LastSeen) && d.Revoked && !d.Unlocked &&
		d.ID != "" && d.Attempts.Device == d.ID && d.Attempts.Failures > 0 &&
		d.Revision > 0 && d.Epoch > 0
}

// Reconstruct the only permitted failure delta. An unsuccessful attempt
// cannot change a revocation, remote lock, registration, historical session,
// metadata, epoch or revision. A first encounter has no session or login.
func failureAt(s access.Scope, before Device, info Info, at time.Time, fresh bool) (Device, access.Decision) {
	var zero Device
	if !fresh {
		// A session attempt has no authority to supply device metadata.
		info = before.Info
	}
	if !s.Valid() || !at.After(time.Unix(0, 0)) || (!info.Platform.Mobile() && !info.Platform.Desktop()) ||
		at.Before(before.Info.LastSeen) || before.Remote {
		return zero, access.Decision{}
	}
	next := before
	if before == zero {
		if !fresh {
			return zero, access.Decision{}
		}
		info.LoginAt = time.Time{}
		info.LastSeen = at.UTC()
		next = Device{ID: s.Device, Info: info, Revision: 1, Attempts: access.Attempt{Account: s.Account, Device: s.Device, Generation: s.Generation}}
	} else if before.ID != s.Device || before.Info.Platform != info.Platform || before.Revision == 0 ||
		before.Revoked && (!fresh || before.Unlocked || before.Epoch == 0) || before.Attempts.RevokedFailureAt != 0 && !before.PendingRetry() ||
		!fresh && before.Session == "" {
		return zero, access.Decision{}
	}
	gate := access.State{Scope: s, Attempts: next.Attempts}
	d := gate.FailedDecision(at)
	if d.Status != access.Wrong {
		return zero, access.Decision{}
	}
	if before.Revoked {
		if at.Year() > 9999 || at.Nanosecond()%1000 != 0 {
			return zero, access.Decision{}
		}
		d.Attempts.RevokedFailureAt = at.UnixMicro()
	}
	next.Attempts = d.Attempts
	next.Unlocked = false
	return next, d
}

// RecordPINFailure is called only after the one-use classifier returned
// NoMatch. Fresh is derived from the bound login transaction, never a client.
func (r *Registry) RecordPINFailure(s access.Scope, info Info, at time.Time, fresh bool) (access.Decision, error) {
	if r == nil || r.Machines == nil || r.Scope(s.Device) != s {
		return access.Decision{}, identity.Denied
	}
	before, exists := r.Machines[s.Device]
	if exists && before.ID != s.Device {
		return access.Decision{}, identity.Stale
	}
	next, d := failureAt(s, before, info, at, fresh)
	if d.Status != access.Wrong {
		return access.Decision{}, identity.Denied
	}
	r.Machines[s.Device] = next
	return d, nil
}

// ValidPINFailure replays an observed decision. At is the authenticated
// writer time, independent of the proposed penalty and device. It must
// never be reconstructed from the proposed deadline or last observation.
func ValidPINFailure(s access.Scope, before, after Device, at time.Time) bool {
	if at.IsZero() || at.Nanosecond()%1000 != 0 {
		return false
	}
	want, d := failureAt(s, before, after.Info, at.UTC(), true)
	return d.Status == access.Wrong && want == after
}
