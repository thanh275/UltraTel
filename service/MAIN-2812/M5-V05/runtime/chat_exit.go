package m5runtime

import (
	"context"
	"regexp"
	"time"

	"ultratel.local/chat/internal/devices"
	"ultratel.local/chat/internal/m3flow"
)

var ownExitOperation = regexp.MustCompile(`^[0-9a-f]{32}$`)

// EndOwnSession is for the trusted authenticated in-process supervisor only.
// Require separate fresh one-use A3 proof with the exact operation key bound
// to the own logout command, environment and ticket. A ticket alone is not
// proof. Bind ctx to the worker and ticket lifetime and cancel on revocation.
func (h *ChatHost) EndOwnSession(ctx context.Context, t devices.Ticket, op string) error {
	if nilChatPort(ctx) || ctx.Done() == nil {
		return unavailable
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if h == nil || !h.Catalog.validAt(time.Now()) || h.PolicyDB == nil || h.ChatDB == nil ||
		h.PolicyDB == h.ChatDB || h.Feed == nil || h.Feed != h.ownedFeed || h.Services.Feed != nil ||
		h.Consume == nil || h.Load == nil || h.Replay == nil || h.Open == nil || h.Verify == nil ||
		!h.Services.configuredWithoutFeed() || nilChatPort(h.Services.Private.Devices) || nilChatPort(h.TLS.PrivateKey) {
		return unavailable
	}
	if !t.Scope.Valid() || t.Session == "" || t.Epoch == 0 || !ownExitOperation.MatchString(op) {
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
		err = api.EndOwnSession(lease, t, op, h.Services.Private.Devices)
	}
	if parentErr := ctx.Err(); parentErr != nil {
		return parentErr
	}
	if err != nil || lease.Err() != nil || !h.Catalog.validAt(time.Now()) {
		return unavailable
	}
	return nil
}
