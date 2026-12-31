package m3flow

import (
	"context"

	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
	"ultratel.local/chat/internal/storage"
)

// FinishSnapshot authenticates the exact ticket and command and resolves the
// current authorized upload from trusted state before SQL.
type FinishSnapshot func(context.Context, devices.Ticket, c.Command, TransferRequest) (c.Actor, c.Room, storage.Object, error)

type finishHost struct {
	ObjectHost
	gateway *storage.PrivateGateway
	trusted FinishSnapshot
}

// WithFinishGuard requires host.Transfer and trusted to bind the same inventory
// token to the same immutable private bucket evidence for the exact ticket,
// command and upload in the gateway's target environment. Both callbacks must
// reject missing proofs and must never issue writes or use raw input as authority.
func WithFinishGuard(host ObjectHost, gateway *storage.PrivateGateway, trusted FinishSnapshot) (ObjectHost, error) {
	if nilObjectDependency(host) || gateway == nil || trusted == nil {
		return nil, c.Unavailable
	}
	if _, wrapped := host.(*finishHost); wrapped {
		return nil, c.Invalid
	}
	return &finishHost{ObjectHost: host, gateway: gateway, trusted: trusted}, nil
}

func (h *finishHost) Transfer(ctx context.Context, t devices.Ticket, cmd c.Command, r TransferRequest) (OpenTransfer, error) {
	if h == nil || nilObjectDependency(h.ObjectHost) || h.gateway == nil || h.trusted == nil || nilObjectDependency(ctx) || ctx.Err() != nil {
		return nil, c.Unavailable
	}
	want, err := r.Command(t, cmd.ID)
	if err != nil {
		return nil, c.Invalid
	}
	if cmd != want {
		return nil, c.Stale
	}
	current := func() error {
		if ctx.Err() != nil {
			return c.Unavailable
		}
		ok := h.ObjectHost.Current(ctx, t)
		if ctx.Err() != nil {
			return c.Unavailable
		}
		if !ok {
			return c.Denied
		}
		return nil
	}
	if err := current(); err != nil {
		return nil, err
	}
	open, err := h.ObjectHost.Transfer(ctx, t, cmd, r)
	if check := current(); check != nil {
		return nil, check
	}
	if err != nil {
		return nil, messageHostError(err)
	}
	if open == nil {
		return nil, c.Unavailable
	}
	if r.Op != "finishObject" {
		return open, nil
	}
	a, room, obj, err := h.trusted(ctx, t, cmd, r)
	if check := current(); check != nil {
		return nil, check
	}
	if err != nil {
		return nil, messageHostError(err)
	}
	guarded, err := GuardFinish(ctx, t, r, a, room, obj, h.gateway, open)
	if check := current(); check != nil {
		return nil, check
	}
	if err != nil {
		return nil, messageHostError(err)
	}
	if guarded == nil {
		return nil, c.Unavailable
	}
	return guarded, nil
}
