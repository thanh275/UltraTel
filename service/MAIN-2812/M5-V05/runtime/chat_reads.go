package m5runtime

import (
	"context"
	"strings"
	"time"

	"ultratel.local/chat/internal/devices"
	"ultratel.local/chat/internal/m3flow"
)

// ReadDirective targets one exact object revision and a short-lived device
// ticket. RoomVersion and Until must be zero for revocation.
type ReadDirective struct {
	Ticket               devices.Ticket
	Room, Ref            string
	Version, RoomVersion uint64
	Until                time.Time
	Revoke               bool
}

// UpdateDeviceRead is for the trusted in-process supervisor only after A3
// verification. The supervisor must bind ctx to the worker and ticket lifetime
// and cancel it on revocation.
func (h *ChatHost) UpdateDeviceRead(ctx context.Context, d ReadDirective) error {
	if nilChatPort(ctx) || ctx.Done() == nil {
		return unavailable
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	now := time.Now()
	if h == nil || !h.Catalog.validAt(now) || h.PolicyDB == nil || h.ChatDB == nil ||
		h.PolicyDB == h.ChatDB || h.Feed == nil || h.Feed != h.ownedFeed || h.Services.Feed != nil ||
		h.Consume == nil || h.Load == nil || h.Replay == nil || h.Open == nil || h.Verify == nil ||
		h.Services.Gateway == nil || strings.TrimSpace(h.Services.Zone) == "" || nilChatPort(h.Services.Lock) ||
		nilChatPort(h.Services.ObjectHost) || nilChatPort(h.Services.CallRows) || nilChatPort(h.Services.Adapter) ||
		nilChatPort(h.Services.Resolver) || nilChatPort(h.Services.CallHost) || nilChatPort(h.TLS.PrivateKey) {
		return unavailable
	}
	if !d.Ticket.Scope.Valid() || d.Ticket.Session == "" || d.Ticket.Epoch == 0 ||
		strings.TrimSpace(d.Room) == "" || strings.TrimSpace(d.Ref) == "" || d.Version == 0 {
		return unavailable
	}
	if d.Revoke {
		if d.RoomVersion != 0 || !d.Until.IsZero() {
			return unavailable
		}
	} else if d.RoomVersion == 0 || !d.Until.After(now) || d.Until.After(h.Catalog.until) || d.Until.After(now.Add(5*time.Minute)) {
		return unavailable
	}
	channel, err := PolicyChannel(h.PolicyDB, h.OwnerOrigin, h.PublicOrigin, h.Catalog)
	if err != nil {
		return unavailable
	}
	api, err := m3flow.NewDomainAPI(h.ChatDB, channel.Service.Environment, channel.PublicOrigin, h.Consume, h.Load, h.Replay, h.Open, h.Verify)
	if err != nil {
		return unavailable
	}
	lease, cancel := context.WithDeadline(ctx, h.Catalog.until)
	defer cancel()
	if lease.Err() == nil {
		if d.Revoke {
			err = api.RevokeDeviceRead(lease, d.Ticket, d.Room, d.Ref, d.Version)
		} else {
			rows := m3flow.ObjectReadRows{Zone: h.Services.Zone, Lock: h.Services.Lock}
			err = api.GrantDeviceRead(lease, d.Ticket, rows, d.Room, d.Ref, d.Version, d.RoomVersion, d.Until)
		}
	}
	if parentErr := ctx.Err(); parentErr != nil {
		return parentErr
	}
	if err != nil || lease.Err() != nil || !h.Catalog.validAt(time.Now()) {
		return unavailable
	}
	return nil
}
