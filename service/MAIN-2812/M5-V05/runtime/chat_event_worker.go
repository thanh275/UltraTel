package m5runtime

import (
	"context"
	"time"

	"ultratel.local/chat/internal/devices"
	"ultratel.local/chat/internal/m3flow"
)

type ChatEvent struct {
	Kind, ID string
	Ticket   devices.Ticket
	Revision uint64
}

// ChatClaim belongs to one committed event. Trusted providers must enforce
// freshness and live fencing throughout delivery and make delivery idempotent.
// Finish must atomically consume the claim under the same live fence. Never
// reissue a consumed claim. Release performs cleanup only, even after Finish.
type ChatClaim struct {
	Event   ChatEvent
	Current func() bool
	Finish  func(context.Context) error
	Release func()
}

// ChatNext must block until it claims one unique committed event in the
// requested environment or returns an error, honoring context cancellation.
type ChatNext func(context.Context, string) (ChatClaim, error)

// RunEvents runs a private supervisor's event worker one claim at a time.
func (h *ChatHost) RunEvents(ctx context.Context, d ChatDeliveries, next ChatNext) error {
	if nilChatPort(ctx) || ctx.Done() == nil {
		return unavailable
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if h == nil || !h.Catalog.validAt(time.Now()) || h.PolicyDB == nil || h.ChatDB == nil ||
		h.PolicyDB == h.ChatDB || h.Feed == nil || h.Feed != h.ownedFeed || h.Services.Feed != nil ||
		h.Consume == nil || h.Load == nil || h.Replay == nil || h.Open == nil || h.Verify == nil ||
		!h.Services.configuredWithoutFeed() || nilChatPort(h.TLS.PrivateKey) ||
		next == nil || !d.configured(h) {
		return unavailable
	}
	channel, err := PolicyChannel(h.PolicyDB, h.OwnerOrigin, h.PublicOrigin, h.Catalog)
	if err != nil || channel.Service.Environment != d.Environment {
		return unavailable
	}
	api, err := m3flow.NewDomainAPI(h.ChatDB, channel.Service.Environment, channel.PublicOrigin, h.Consume, h.Load, h.Replay, h.Open, h.Verify)
	if err != nil {
		return unavailable
	}
	worker, cancel := context.WithDeadline(ctx, h.Catalog.until)
	defer cancel()
	live := func() bool {
		return worker.Err() == nil && h.Catalog.validAt(time.Now())
	}
	process := func() bool {
		claim, err := next(worker, d.Environment)
		if claim.Release != nil {
			defer claim.Release()
		}
		if err != nil || claim.Release == nil || claim.Current == nil || claim.Finish == nil {
			return false
		}
		if !live() || !claim.Current() || !live() {
			return false
		}
		err = d.deliver(worker, h, api, claim.Event)
		if !live() || !claim.Current() || !live() || err != nil {
			return false
		}
		return claim.Finish(worker) == nil && live()
	}
	for live() && process() {
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return unavailable
}
