package m5runtime

import (
	"context"
	"time"

	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
	"ultratel.local/chat/internal/rtc"
)

// ServeAttachment blocks for one authenticated transport attachment. The
// trusted caller must use an immutable host from NewChatHost and supply an
// already verified issueCallGrant command, its ticket and its exact channel.
// The supervisor must bind ctx to both the worker lifetime and that transport
// grant, cancelling it on remote detach, revocation or worker shutdown.
func (h *ChatHost) ServeAttachment(ctx context.Context, t devices.Ticket, cmd c.Command, source rtc.Connected) error {
	if nilChatPort(ctx) || ctx.Done() == nil {
		return unavailable
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if h == nil || h.Feed == nil || h.Feed != h.ownedFeed || h.Services.Feed != nil ||
		!h.Catalog.validAt(time.Now()) || nilChatPort(source) {
		return unavailable
	}
	lease, cancel := context.WithDeadline(ctx, h.Catalog.until)
	defer cancel()
	if lease.Err() == nil {
		detach, err := h.Feed.Attach(t, cmd, source)
		if err == nil && detach != nil {
			defer detach()
			<-lease.Done()
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return unavailable
}
