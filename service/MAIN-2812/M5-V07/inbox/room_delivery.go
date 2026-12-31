package inbox

import (
	"context"
	"time"
	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
	"ultratel.local/chat/internal/rtc"
	"ultratel.local/chat/internal/storage"
)

// RoomDelivery is private to the application. Each trusted sink must freshly
// recheck device, session, ACL, room version, expiry and revocation immediately
// before use. Consume once synchronously. Never reuse or transfer the permit
// or grant after return.
type RoomDelivery struct {
	Rooms         RoomDB
	Current       func(context.Context, devices.Ticket, RoomKey) bool
	Objects       ObjectSource
	Calls         CallSource
	HandoffObject func(context.Context, devices.Ticket, RoomKey, storage.Permit) error
	HandoffCall   func(context.Context, devices.Ticket, RoomKey, rtc.Grant) error
}

func (h RoomDelivery) active(ctx context.Context, t devices.Ticket, k RoomKey) bool {
	if missingReceiver(ctx) || missingReceiver(h.Current) || !t.Scope.Valid() || t.Session == "" || t.Epoch == 0 || k.ID == "" || k.Kind == "" || k.Version == 0 {
		return false
	}
	deadline, ok := ctx.Deadline()
	return ok && ctx.Err() == nil && deadline.After(time.Now()) && h.Current(ctx, t, k) && ctx.Err() == nil && deadline.After(time.Now())
}

func (h RoomDelivery) DeliverObject(ctx context.Context, t devices.Ticket, k RoomKey, ref string, ttl time.Duration) error {
	if missingReceiver(h.Objects) || missingReceiver(h.HandoffObject) || !h.active(ctx, t, k) {
		return c.Denied
	}
	src := h.Objects
	if scoped, ok := src.(actorObjectSource); ok {
		src = scoped.forRead(t)
		if missingReceiver(src) {
			return c.Denied
		}
	}
	p, err := h.Rooms.ReadObject(ctx, t, k, src, ref, ttl)
	if err != nil || p.Viewer != (c.Actor{Ticket: t}).Key() || p.Device != t.Scope.Device || p.Session != t.Session || p.Epoch != t.Epoch || p.RoomVersion != k.Version || p.Reference != ref || p.Reference == "" || p.ReferenceVersion == 0 || p.Method != "GET" || p.Zone == "" || p.Object == "" || p.Version == "" || p.Bytes <= 0 || !p.Until.After(time.Now()) {
		return c.Denied
	}
	ctx, cancel := context.WithDeadline(ctx, p.Until)
	defer cancel()
	if !h.active(ctx, t, k) {
		return c.Denied
	}
	err = h.HandoffObject(ctx, t, k, p)
	if !h.active(ctx, t, k) || err != nil {
		return c.Denied
	}
	return nil
}

func (h RoomDelivery) DeliverCall(ctx context.Context, t devices.Ticket, k RoomKey, id string) error {
	if missingReceiver(h.Calls) || missingReceiver(h.HandoffCall) || !h.active(ctx, t, k) {
		return c.Denied
	}
	g, err := h.Rooms.AdmitCall(ctx, t, k, h.Calls, id)
	if err != nil || id == "" || g.Binding.Seat == 0 || g.Binding != rtc.Bind(k.ID, id, c.Actor{Ticket: t}, g.Binding.Seat) || g.Epoch == 0 || g.Route == "" || g.Issued.IsZero() || g.Issued.After(time.Now()) || !g.Until.After(time.Now()) {
		return c.Denied
	}
	ctx, cancel := context.WithDeadline(ctx, g.Until)
	defer cancel()
	if !h.active(ctx, t, k) {
		return c.Denied
	}
	err = h.HandoffCall(ctx, t, k, g)
	if !h.active(ctx, t, k) || err != nil {
		return c.Denied
	}
	return nil
}
