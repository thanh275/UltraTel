package alerts

import (
	"context"

	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
	"ultratel.local/chat/internal/identity"
	"ultratel.local/chat/internal/notify"
)

type DeviceDelivery struct {
	// Load atomically claims a committed outbox ID once and resolves the exact
	// recipient ticket and canonical registry at trusted time over a secure channel.
	Load func(context.Context, string) (c.Actor, notify.Envelope, error)
	// Send must recheck exact live device and event eligibility at commit,
	// deduplicate by ID and session, and never retry an ambiguous handoff.
	Send func(context.Context, devices.Ticket, string, string, notify.Notice) error
}

type deviceChannel struct {
	ctx    context.Context
	ticket devices.Ticket
	id     string
	send   func(context.Context, devices.Ticket, string, string, notify.Notice) error
	called bool
}

func (s *deviceChannel) SendOnce(id, session string, notice notify.Notice) error {
	if s.called || s.ctx.Err() != nil {
		return identity.Unavailable
	}
	if id != s.id || session != s.ticket.Session {
		return identity.Stale
	}
	s.called = true
	return s.send(s.ctx, s.ticket, id, session, notice)
}

func deviceDeliveryError(err error) error {
	switch err {
	case identity.Stale, identity.Denied:
		return err
	default:
		return identity.Unavailable
	}
}

func (d DeviceDelivery) Deliver(ctx context.Context, id string) error {
	if ctx == nil || ctx.Err() != nil || d.Load == nil || d.Send == nil {
		return identity.Unavailable
	}
	if id == "" {
		return identity.Stale
	}
	a, x, err := d.Load(ctx, id)
	if ctx.Err() != nil {
		return identity.Unavailable
	}
	if err != nil {
		return deviceDeliveryError(err)
	}
	t := a.Ticket
	if x.ID != id || !t.Scope.Valid() || t.Scope != a.Registry.Scope(t.Scope.Device) || x.Session == "" || x.Session != t.Session || a.At.IsZero() {
		return identity.Stale
	}
	sink := &deviceChannel{ctx: ctx, ticket: t, id: id, send: d.Send}
	err = DeviceAlert(a, x, sink)
	if ctx.Err() != nil {
		return identity.Unavailable
	}
	if err != nil {
		return deviceDeliveryError(err)
	}
	if !sink.called {
		return identity.Unavailable
	}
	return nil
}
