package m4flow

import (
	"context"

	"ultratel.local/chat/internal/calls"
	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
)

// RingDelivery uses trusted host capabilities for one committed ring outbox item.
type RingDelivery struct {
	// Load must lock and read a consistent, current authorized snapshot of the
	// call event, receiver, all registries, permissions, device status and
	// verified target at trusted time. Returned data must remain stable.
	Load func(context.Context, string, devices.Ticket) (Snapshot, calls.Destination, error)
	// Offer must atomically recheck eligibility, target and expiry at handoff
	// and deduplicate by call, revision and exact ticket. It must not retry.
	// Success indicates handoff only and provides no proof of pickup.
	Offer func(context.Context, devices.Ticket, calls.Ring) error
}

func ringDeliveryError(err error) error {
	switch err {
	case nil, c.Invalid, c.Denied, c.Stale, c.Unavailable:
		return err
	default:
		return c.Unavailable
	}
}

func (r RingDelivery) Deliver(ctx context.Context, call string, revision uint64, t devices.Ticket) error {
	if r.Load == nil || r.Offer == nil {
		return c.Unavailable
	}
	if ctx == nil || !validCallText(call) || revision == 0 || !t.Scope.Valid() || t.Session == "" || t.Epoch == 0 {
		return c.Invalid
	}
	if ctx.Err() != nil {
		return c.Unavailable
	}
	s, d, err := r.Load(ctx, call, t)
	if ctx.Err() != nil {
		return c.Unavailable
	}
	if err != nil {
		return ringDeliveryError(err)
	}
	now := s.Actor.At
	if now.IsZero() {
		return c.Unavailable
	}
	if d.Actor.Ticket != t || d.Target.Ticket != t {
		return c.Denied
	}
	to := d.Actor.Key()
	d.Actor.Registry = s.Registry[to]
	d.Actor.At = now
	if !d.Target.Live(d.Actor) {
		return c.Denied
	}
	x := s.Active[call]
	if x.ID != call || !x.Live() || x.Revision != revision {
		return c.Stale
	}
	rings := Fanout(s, call, to, []calls.Destination{d})
	if len(rings) != 1 {
		return c.Denied
	}
	ring := rings[0]
	if ring.Device != t.Scope.Device || ring.Call != call || ring.Revision != revision || !ring.Until.After(now) || ring.Plan.EventID != call {
		return c.Denied
	}
	if ctx.Err() != nil {
		return c.Unavailable
	}
	err = r.Offer(ctx, t, ring)
	if ctx.Err() != nil {
		return c.Unavailable
	}
	return ringDeliveryError(err)
}
