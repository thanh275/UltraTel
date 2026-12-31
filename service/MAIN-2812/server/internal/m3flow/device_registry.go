package m3flow

import (
	"context"
	"database/sql"
	"time"

	"ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
)

func matchesDeviceProjection(projected, full devices.Registry, t devices.Ticket) bool {
	p, f := projected.Owner, full.Owner
	if projected.Scope(t.Scope.Device) != t.Scope || full.Scope(t.Scope.Device) != t.Scope ||
		p.Revision == 0 || p.Revision != f.Revision {
		return false
	}
	a, ok := projected.Machines[t.Scope.Device]
	b, found := full.Machines[t.Scope.Device]
	return ok && found && a.ID == t.Scope.Device && b.ID == a.ID &&
		a.Session == t.Session && b.Session == a.Session && a.Epoch == t.Epoch && b.Epoch == a.Epoch &&
		a.Revision != 0 && b.Revision == a.Revision && a.Info.Platform == b.Info.Platform &&
		a.Remote == b.Remote && a.Revoked == b.Revoked && a.Unlocked == b.Unlocked &&
		a.Attempts.For(t.Scope) && b.Attempts.For(t.Scope) && a.Attempts.Failures == b.Attempts.Failures &&
		a.Attempts.Until.Truncate(time.Microsecond).Equal(b.Attempts.Until.Truncate(time.Microsecond))
}

func (api M2API) lockDeviceActor(ctx context.Context, tx *sql.Tx, t devices.Ticket, rows DeviceRows) (chatcore.Actor, error) {
	var zero chatcore.Actor
	if nilDeviceInput(ctx) || ctx.Err() != nil || tx == nil || nilDeviceInput(api.Authority) || nilDeviceInput(rows) {
		return zero, chatcore.Unavailable
	}
	if !t.Scope.Valid() || t.Session == "" || t.Epoch == 0 {
		return zero, chatcore.Denied
	}
	lock := func() (chatcore.Actor, error) {
		a, err := api.Authority.LockActor(ctx, tx, t)
		if ctx.Err() != nil {
			return zero, chatcore.Unavailable
		}
		if err != nil {
			return zero, deviceActionError(err)
		}
		if a.Ticket != t || !validSession(a) {
			return zero, chatcore.Denied
		}
		a.Registry = a.Registry.Copy()
		return a, nil
	}
	actor, err := lock()
	if err != nil {
		return zero, err
	}
	locked := actor
	locked.Registry = actor.Registry.Copy()
	full, err := rows.LockRegistry(ctx, tx, locked)
	if ctx.Err() != nil {
		return zero, chatcore.Unavailable
	}
	if err != nil {
		return zero, deviceActionError(err)
	}
	full = full.Copy()
	fresh, err := lock()
	if err != nil {
		return zero, err
	}
	if fresh.At.Before(actor.At) {
		return zero, chatcore.Denied
	}
	if !matchesDeviceProjection(actor.Registry, full, t) || !matchesDeviceProjection(fresh.Registry, full, t) {
		return zero, chatcore.Stale
	}
	sessions := make(map[string]bool, len(full.Machines))
	for id, device := range full.Machines {
		if id == "" || device.ID != id || sessions[device.Session] {
			return zero, chatcore.Stale
		}
		if device.Session != "" {
			sessions[device.Session] = true
		}
	}
	fresh.Registry = full
	if !validSession(fresh) {
		return zero, chatcore.Denied
	}
	if ctx.Err() != nil {
		return zero, chatcore.Unavailable
	}
	return fresh, nil
}
