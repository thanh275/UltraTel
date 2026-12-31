package alerts

import (
	"maps"

	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/control"
	"ultratel.local/chat/internal/devices"
)

// RetireTarget clears a stale registration for an ended session, including local
// logout. A new session must bind a fresh slot.
func RetireTarget(t Target, ended devices.Ticket) (Target, error) {
	if !ended.Scope.Valid() || ended.Session == "" || ended.Epoch == 0 {
		return Target{}, c.Invalid
	}
	if t.Ticket != ended || t.Handle == "" {
		return t, nil
	}
	if t.Revision == 0 {
		return Target{}, c.Stale
	}
	revision, err := c.Next(t.Revision)
	if err != nil {
		return Target{}, err
	}
	t = t.Revoke(ended.Session)
	t.Revision = revision
	return t, nil
}

// RetireTargets consumes trusted DeviceChange.Invalidations under the device
// transaction lock. Write and commit the returned targets atomically with the
// registry, events and invalidations. Roll back the transaction on any error.
func RetireTargets(current map[string]Target, invalidations []control.DeviceInvalidation) (map[string]Target, error) {
	next := maps.Clone(current)
	for _, inv := range invalidations {
		switch inv.Kind {
		case "locked", "released", "revoked":
		default:
			return nil, c.Invalid
		}
		ended := inv.Ticket
		if !ended.Scope.Valid() || ended.Session == "" || ended.Epoch == 0 || inv.Revision == 0 || inv.Epoch == 0 || inv.Epoch != ended.Epoch+1 {
			return nil, c.Invalid
		}
		id := ended.Scope.Device
		t, ok := next[id]
		if !ok {
			continue
		}
		retired, err := RetireTarget(t, ended)
		if err != nil {
			return nil, err
		}
		next[id] = retired
	}
	return next, nil
}
