package m5runtime

import (
	"context"
	"regexp"
	"time"

	"ultratel.local/chat/internal/devices"
	"ultratel.local/chat/internal/groups"
	"ultratel.local/chat/internal/m3flow"
)

var groupLineRoomID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,256}$`)

// ReadGroupLine is for the trusted in-process supervisor only. After fresh
// single-use A3 verification, bind ctx's deadline and cancellation to the active
// worker, exact command, environment, ticket, room membership and event.
// Preview must lock the canonical directory, group and event through commit.
// The trusted provider must revalidate authorization at handoff, cancel on
// change and never cache or reuse the result across authorization changes.
func (h *ChatHost) ReadGroupLine(ctx context.Context, t devices.Ticket, room string, seq uint64) (groups.SystemLine, error) {
	if nilChatPort(ctx) || ctx.Done() == nil {
		return groups.SystemLine{}, unavailable
	}
	if err := ctx.Err(); err != nil {
		return groups.SystemLine{}, err
	}
	deadline, ok := ctx.Deadline()
	now := time.Now()
	if !ok || !now.Before(deadline) || h == nil || !h.Catalog.validAt(now) || deadline.After(h.Catalog.until) ||
		h.PolicyDB == nil || h.ChatDB == nil || h.PolicyDB == h.ChatDB ||
		h.Feed == nil || h.Feed != h.ownedFeed || h.Services.Feed != nil ||
		h.Consume == nil || h.Load == nil || h.Replay == nil || h.Open == nil || h.Verify == nil ||
		!h.Services.configuredWithoutFeed() || nilChatPort(h.Services.Private.Devices) ||
		h.Services.Private.Preview == nil || nilChatPort(h.TLS.PrivateKey) {
		return groups.SystemLine{}, unavailable
	}
	if !t.Scope.Valid() || t.Session == "" || t.Epoch == 0 || !groupLineRoomID.MatchString(room) || seq == 0 || seq > (1<<53)-1 {
		return groups.SystemLine{}, unavailable
	}
	catalog := h.Catalog
	environment := catalog.environment
	channel, err := PolicyChannel(h.PolicyDB, h.OwnerOrigin, h.PublicOrigin, catalog)
	if err != nil || channel.Service.Environment != environment {
		return groups.SystemLine{}, unavailable
	}
	api, err := m3flow.NewDomainAPI(h.ChatDB, channel.Service.Environment, channel.PublicOrigin, h.Consume, h.Load, h.Replay, h.Open, h.Verify)
	if err != nil || nilChatPort(api.Authority) || api.Authority.Environment() != environment {
		return groups.SystemLine{}, unavailable
	}
	lease, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return groups.SystemLine{}, err
	}
	now = time.Now()
	if lease.Err() != nil || !now.Before(deadline) || h.Catalog != catalog || !catalog.validAt(now) ||
		deadline.After(catalog.until) || catalog.environment != environment {
		return groups.SystemLine{}, unavailable
	}
	line, err := api.ReadGroupLine(lease, t, room, seq, h.Services.Private.Preview)
	if parentErr := ctx.Err(); parentErr != nil {
		return groups.SystemLine{}, parentErr
	}
	now = time.Now()
	if err != nil || lease.Err() != nil || !now.Before(deadline) || h.Catalog != catalog || !catalog.validAt(now) ||
		deadline.After(catalog.until) || catalog.environment != environment || api.Authority.Environment() != environment {
		return groups.SystemLine{}, unavailable
	}
	switch line.Kind {
	case "group.created", "group.joined", "group.left", "group.promoted", "group.avatar",
		"group.pin", "group.timer", "group.deleted", "group.transferred":
		return line, nil
	default:
		return groups.SystemLine{}, unavailable
	}
}
