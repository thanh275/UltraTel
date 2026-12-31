package inbox

import (
	"context"
	"database/sql"
	"math"
	"time"

	"ultratel.local/chat/internal/access"
	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/control"
	"ultratel.local/chat/internal/devices"
)

// ProjectPINAccess binds the host projection to a single Unlock decision.
// No caller-supplied time, expiry exception or replacement input is accepted.
// The caller holds the serializable writer transaction through SavePIN and
// RequirePIN and rolls back the entire projection on any later failure.
func ProjectPINAccess(ctx context.Context, tx *sql.Tx, env string, in control.Input, before devices.Registry, m control.Mutation, deadline time.Time) error {
	at, history := m.PINProjection(in)
	old, next := before.Machines[in.Scope.Device], m.Next.Registry.Machines[in.Scope.Device]
	if at.IsZero() || in.NewSession == "" && (in.Current.Scope != in.Scope || !before.Current(in.Current)) ||
		in.NewSession != "" && (in.Current != (devices.Ticket{}) || in.NewSession == old.Session) {
		return c.Denied
	}
	if history {
		// The old ticket is neither used nor issued. Only an unchanged
		// blocked gate or a replayable failed decision can take this path.
		if !deadline.IsZero() || old.Revoked || old.Session != next.Session || old.Epoch != next.Epoch ||
			old.Revision != next.Revision || old.Info != next.Info {
			return c.Denied
		}
		if old == next {
			block := before.State(in.Scope.Device).Block(at)
			if block != m.Reply.Status || block != access.Timed && block != access.RemoteLocked {
				return c.Denied
			}
		} else if next.Attempts == old.Attempts || m.Reply.Status == access.RemoteLocked ||
			(m.Reply.Status == access.Timed) != at.Before(next.Attempts.Until) {
			return c.Denied
		}
	}
	return projectAccess(ctx, tx, env, in.Scope, before, m.Next.Registry, m.Reply.Ticket, deadline, history, at)
}

// ProjectAccess serves only locked refresh. It cannot take a caller's PIN
// timestamp, advance a penalty, issue a new session or skip its expiry.
func ProjectAccess(ctx context.Context, tx *sql.Tx, env string, scope access.Scope, before, after devices.Registry, issued devices.Ticket, deadline time.Time) error {
	old, next := before.Machines[scope.Device], after.Machines[scope.Device]
	if !deadline.IsZero() || old.Session == "" || old.Revoked ||
		issued == (devices.Ticket{}) && old != next ||
		issued != (devices.Ticket{}) && (issued.Session != old.Session || next.Unlocked) {
		return c.Denied
	}
	return projectAccess(ctx, tx, env, scope, before, after, issued, deadline, false, time.Time{})
}

func projectAccess(ctx context.Context, tx *sql.Tx, env string, scope access.Scope, before, after devices.Registry, issued devices.Ticket, deadline time.Time, history bool, at time.Time) error {
	if nilRegistryInput(ctx) || ctx.Err() != nil || tx == nil {
		return c.Unavailable
	}
	id := scope.Device
	if !token.MatchString(env) || !scope.Valid() || !token.MatchString(scope.Account) || !token.MatchString(id) ||
		scope.Generation > math.MaxInt64 || scope.PinEpoch > math.MaxInt64 || before.Owner.Revision > math.MaxInt64 ||
		before.Scope(id) != scope || after.Scope(id) != scope || before.Owner != after.Owner || before.EraseSet != after.EraseSet ||
		before.Machines == nil || after.Machines == nil {
		return c.Denied
	}
	for key, d := range before.Machines {
		if ctx.Err() != nil {
			return c.Unavailable
		}
		if n, ok := after.Machines[key]; !ok || (key != id && n != d) || d.Epoch > math.MaxInt64 || d.Revision > math.MaxInt64 || d.Attempts.Failures > math.MaxInt64 {
			return c.Denied
		}
	}
	old, existed := before.Machines[id]
	next, present := after.Machines[id]
	wantCount := len(before.Machines)
	if present && !existed {
		wantCount++
	}
	if len(after.Machines) != wantCount {
		return c.Denied
	}
	changed := existed != present || old != next
	hasTicket := issued != (devices.Ticket{})
	fresh := changed && next.Session != "" && next.Session != old.Session
	if !changed && hasTicket || fresh != !deadline.IsZero() || hasTicket && (issued.Scope != scope || !after.Current(issued)) {
		return c.Denied
	}
	if err := matchRegistry(ctx, tx, env, before); err != nil {
		return err
	}
	if !at.IsZero() {
		at = at.UTC()
		if !at.After(time.Unix(0, 0)) || at.Year() > 9999 || at.Nanosecond()%1000 != 0 || at.Before(old.Info.LastSeen) ||
			old.Attempts.RevokedFailureAt != 0 && (!old.PendingRetry() || at.UnixMicro() < old.Attempts.RevokedFailureAt) {
			return c.Denied
		}
	}
	var now time.Time
	if changed || !at.IsZero() {
		var start time.Time
		if tx.QueryRowContext(ctx, `SELECT transaction_timestamp(),clock_timestamp()`).Scan(&start, &now) != nil || start.IsZero() || now.IsZero() || ctx.Err() != nil {
			return c.Unavailable
		}
		if !at.IsZero() && (at.Before(start) || at.After(now)) {
			return c.Denied
		}
	}
	if changed {
		if next.ID != id || next.Revoked && !old.Revoked || next.Remote || old.Remote || !next.Attempts.For(scope) ||
			next.Revision == 0 || next.Revision > math.MaxInt64 || next.Epoch > math.MaxInt64 || next.Attempts.Failures > math.MaxInt64 ||
			(!next.Info.Platform.Mobile() && !next.Info.Platform.Desktop()) {
			return c.Denied
		}
		if fresh {
			deadline = deadline.UTC().Truncate(time.Microsecond)
			if !hasTicket || deadline.Year() > 294276 || !deadline.After(now) {
				return c.Denied
			}
		}
		if !validAccessTurn(before, scope, old, next, issued, now, at, existed) {
			return c.Denied
		}
		if ctx.Err() != nil {
			return c.Unavailable
		}
		if err := writeAccessRow(ctx, tx, env, scope, old, next, issued, deadline, history); err != nil {
			return err
		}
	}
	if err := matchRegistry(ctx, tx, env, after); err != nil {
		return err
	}
	// Both full projections, including the old digest, flags, epochs,
	// penalty and finite expiry, matched under the same locks. SQLPINRows
	// also compares the pre-classification expiry after every callback.
	if !history && !next.Revoked && next.Session != "" {
		const live = `SELECT valid_until FROM authority.device
 WHERE environment=$1 AND account_id=$2 AND generation=$3 AND device_id=$4
 AND isfinite(valid_until) AND valid_until>clock_timestamp() FOR SHARE`
		var until time.Time
		err := tx.QueryRowContext(ctx, live, env, scope.Account, scope.Generation, id).Scan(&until)
		if ctx.Err() != nil || err != nil && err != sql.ErrNoRows {
			return c.Unavailable
		}
		if err == sql.ErrNoRows || fresh && !until.UTC().Truncate(time.Microsecond).Equal(deadline) {
			return c.Stale
		}
	}
	if ctx.Err() != nil {
		return c.Unavailable
	}
	return nil
}

func validAccessTurn(before devices.Registry, scope access.Scope, old, next devices.Device, issued devices.Ticket, now, observed time.Time, existed bool) bool {
	if !observed.IsZero() {
		if observed.After(now) || observed.Nanosecond()%1000 != 0 || !observed.After(time.Unix(0, 0)) {
			return false
		}
		now = observed
	}
	validTime := func(at time.Time) bool {
		return at.After(time.Unix(0, 0)) && !at.After(now) && (observed.IsZero() || at.Equal(observed))
	}
	gate := before.State(scope.Device)
	gate.Revoked = false // A revoked device may start a fresh PIN flow.
	if gate.Block(now) != access.Open {
		return false
	}
	current := devices.Ticket{Scope: scope, Session: old.Session, Epoch: old.Epoch}
	if issued != (devices.Ticket{}) {
		if old.Epoch >= math.MaxInt64 {
			return false
		}
		r := before.Copy()
		var expected devices.Ticket
		var err error
		switch {
		case next.Session != old.Session:
			if old.Revision >= math.MaxInt64 || !validTime(next.Info.LoginAt) {
				return false
			}
			expected, err = r.Admit(scope, issued.Session, next.Info, next.Info.LoginAt)
		case next.Unlocked:
			if !validTime(next.Info.LastSeen) {
				return false
			}
			expected, err = r.Reopen(current, next.Info.LastSeen)
		default:
			var status access.Status
			expected, status, err = r.RefreshLocked(scope, old.Session, old.Revision, now)
			if status != access.Open {
				return false
			}
		}
		return err == nil && expected == issued && r.Machines[scope.Device] == next
	}
	if next.Unlocked {
		return false
	}
	if !existed && next.PendingRestart(scope) {
		// Only fresh erase may add a machine without a ticket or a failure.
		// SQLPINRows verifies the exact role and server observation time.
		r := before.Copy()
		return validTime(next.Info.LastSeen) && r.ObserveRestart(scope, next.Info, next.Info.LastSeen) == nil &&
			r.Machines[scope.Device] == next
	}
	if next.Attempts == old.Attempts {
		if !before.EraseSet || old.Epoch >= math.MaxInt64 {
			return false
		}
		r := before.Copy()
		return r.Relock(current) == nil && r.Machines[scope.Device] == next
	}
	// Never reconstruct this instant from a penalty, metadata or a later clock.
	return !observed.IsZero() && devices.ValidPINFailure(scope, old, next, observed)
}
