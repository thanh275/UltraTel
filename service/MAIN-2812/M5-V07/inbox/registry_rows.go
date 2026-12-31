package inbox

import (
	"context"
	"database/sql"
	"maps"
	"reflect"
	"slices"
	"time"

	"ultratel.local/chat/internal/alerts"
	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/control"
	"ultratel.local/chat/internal/devices"
	"ultratel.local/chat/internal/m3flow"
)

type guardedDeviceRows struct {
	env  string
	rows m3flow.DeviceRows
}

func nilRegistryInput(input any) bool {
	v := reflect.ValueOf(input)
	switch v.Kind() {
	case reflect.Invalid:
		return true
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return v.IsNil()
	}
	return false
}

// GuardDevices binds the authority projection to the trusted provider's transaction.
// The provider owns the complete encrypted registry, D1 count, claims,
// invalidations, event fences and targets. It must never write authority.device.
func GuardDevices(env string, rows m3flow.DeviceRows) (m3flow.DeviceRows, error) {
	if !token.MatchString(env) || nilRegistryInput(rows) {
		return nil, c.Unavailable
	}
	switch rows.(type) {
	case guardedDeviceRows, *guardedDeviceRows:
		return nil, c.Unavailable
	}
	return guardedDeviceRows{env: env, rows: rows}, nil
}

func (g guardedDeviceRows) check(ctx context.Context, tx *sql.Tx, actor c.Actor) error {
	if nilRegistryInput(ctx) || ctx.Err() != nil || tx == nil || !token.MatchString(g.env) || nilRegistryInput(g.rows) {
		return c.Unavailable
	}
	t := actor.Ticket
	m := actor.Registry.Machines[t.Scope.Device]
	if actor.Authorize() != nil || !actor.Registry.Current(t) || !token.MatchString(t.Scope.Account) ||
		!token.MatchString(t.Scope.Device) || actor.Registry.Owner.Revision == 0 || m.Revision == 0 ||
		!m.Attempts.For(t.Scope) {
		return c.Denied
	}
	return nil
}

func registryRowsError(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return c.Unavailable
	}
	switch err {
	case nil, c.Invalid, c.Denied, c.Stale, c.Unavailable:
		return err
	default:
		return c.Unavailable
	}
}

func (g guardedDeviceRows) LockRegistry(ctx context.Context, tx *sql.Tx, actor c.Actor) (devices.Registry, error) {
	var zero devices.Registry
	if err := g.check(ctx, tx, actor); err != nil {
		return zero, err
	}
	t := actor.Ticket
	owner := actor.Registry.Owner
	before := actor.Registry.Machines[t.Scope.Device]
	actor.Registry = actor.Registry.Copy()
	full, err := g.rows.LockRegistry(ctx, tx, actor)
	if err := registryRowsError(ctx, err); err != nil {
		return zero, err
	}
	full = full.Copy()
	if full.Owner.ID != owner.ID || full.Owner.Generation != owner.Generation ||
		full.Scope(t.Scope.Device) != t.Scope || !full.Current(t) || !full.Authorize(t, actor.At) {
		return zero, c.Denied
	}
	current := full.Machines[t.Scope.Device]
	if full.Owner.Revision != owner.Revision || current.Revision != before.Revision ||
		current.Info.Platform != before.Info.Platform || current.Remote != before.Remote ||
		current.Revoked != before.Revoked || current.Unlocked != before.Unlocked ||
		current.Attempts.Failures != before.Attempts.Failures ||
		!current.Attempts.Until.Truncate(time.Microsecond).Equal(before.Attempts.Until.Truncate(time.Microsecond)) {
		return zero, c.Stale
	}
	if err := registryRowsError(ctx, matchRegistry(ctx, tx, g.env, full)); err != nil {
		return zero, err
	}
	return full, nil
}

func (g guardedDeviceRows) LockTargets(ctx context.Context, tx *sql.Tx, actor c.Actor, operation string, action devices.Action) (map[string]alerts.Target, error) {
	if err := g.check(ctx, tx, actor); err != nil {
		return nil, err
	}
	actor.Registry = actor.Registry.Copy()
	targets, err := g.rows.LockTargets(ctx, tx, actor, operation, action)
	if err := registryRowsError(ctx, err); err != nil {
		return nil, err
	}
	targets = maps.Clone(targets)
	if targets == nil || ctx.Err() != nil {
		return nil, c.Unavailable
	}
	return targets, nil
}

func (g guardedDeviceRows) SaveDevices(ctx context.Context, tx *sql.Tx, actor c.Actor, operation string, action devices.Action, change control.DeviceChange, next map[string]alerts.Target) (int64, error) {
	if err := g.check(ctx, tx, actor); err != nil {
		return 0, err
	}
	if next == nil || change.Next.Machines == nil {
		return 0, c.Unavailable
	}
	old := actor.Registry.Copy()
	if err := registryRowsError(ctx, matchRegistry(ctx, tx, g.env, old)); err != nil {
		return 0, err
	}
	updated := change.Next.Copy()
	actor.Registry = old.Copy()
	change.Next = updated.Copy()
	change.Events = slices.Clone(change.Events)
	change.Invalidations = slices.Clone(change.Invalidations)
	next = maps.Clone(next)
	if ctx.Err() != nil {
		return 0, c.Unavailable
	}
	n, err := g.rows.SaveDevices(ctx, tx, actor, operation, action, change, next)
	if err := registryRowsError(ctx, err); err != nil {
		return 0, err
	}
	if n != 1 {
		return 0, c.Stale
	}
	if err := registryRowsError(ctx, projectDeviceChanges(ctx, tx, g.env, old, updated)); err != nil {
		return 0, err
	}
	if err := registryRowsError(ctx, matchRegistry(ctx, tx, g.env, updated)); err != nil {
		return 0, err
	}
	return 1, nil
}
