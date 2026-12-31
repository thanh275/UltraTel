package control

import (
	"time"

	"ultratel.local/chat/internal/devices"
	"ultratel.local/chat/internal/identity"
)

// DeviceInvalidation fences UI, sync, notifications and calls using the old ticket.
type DeviceInvalidation struct {
	Ticket          devices.Ticket
	Epoch, Revision uint64
	Kind            string
}

type DeviceChange struct {
	Next          devices.Registry
	Events        []devices.Event
	Invalidations []DeviceInvalidation
}

// DeviceActionStore receives a trusted actor from the authenticated transport.
// UpdateDevices must invoke the callback synchronously exactly once with a locked
// registry snapshot and trusted transaction time. Any error rolls back all changes.
// Commit the registry, outbox events and invalidations atomically before acknowledging
// success. Dispatch only committed outbox events through notify.Deliver.
type DeviceActionStore interface {
	UpdateDevices(actor devices.Ticket, action devices.Action, apply func(devices.Registry, time.Time) (DeviceChange, error)) error
}

func ApplySessionAction(store DeviceActionStore, actor devices.Ticket, action devices.Action) error {
	if store == nil {
		return identity.Unavailable
	}
	called := false
	var applyErr error = identity.Unavailable
	err := store.UpdateDevices(actor, action, func(r devices.Registry, at time.Time) (DeviceChange, error) {
		if called {
			applyErr = identity.Unavailable
			return DeviceChange{}, applyErr
		}
		called = true
		var change DeviceChange
		change, applyErr = sessionActionChange(r, actor, action, at)
		return change, applyErr
	})
	if err != nil {
		return err
	}
	return applyErr
}

func sessionActionChange(r devices.Registry, actor devices.Ticket, action devices.Action, at time.Time) (DeviceChange, error) {
	if at.IsZero() {
		return DeviceChange{}, identity.Unavailable
	}
	next, events, err := r.ApplyDeviceAction(actor, action, at)
	if err != nil {
		return DeviceChange{}, err
	}
	change := DeviceChange{Next: next, Events: events}
	for _, event := range events {
		switch event.Kind {
		case "renamed":
			continue
		case "locked", "released", "revoked":
		default:
			return DeviceChange{}, identity.Stale
		}
		id := event.Target
		old := r.Machines[id]
		ticket := devices.Ticket{Scope: r.Scope(id), Session: old.Session, Epoch: old.Epoch}
		d, ok := next.Machines[id]
		if !r.Current(ticket) || !ok || d.ID != id || next.Scope(id) != ticket.Scope || d.Session != old.Session ||
			d.Epoch == 0 || d.Epoch != old.Epoch+1 || d.Revision == 0 || d.Revision != old.Revision+1 ||
			d.Unlocked || event != next.Event(event.Kind, id) {
			return DeviceChange{}, identity.Stale
		}
		change.Invalidations = append(change.Invalidations, DeviceInvalidation{
			Ticket: ticket, Epoch: d.Epoch, Revision: d.Revision, Kind: event.Kind,
		})
	}
	return change, nil
}
