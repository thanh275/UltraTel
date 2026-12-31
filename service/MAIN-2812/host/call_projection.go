package host

import (
	"context"
	"sync/atomic"

	"ultratel.local/chat/internal/m3flow"
)

// One compiled pair has exactly one preparation. Its one-use installation
// belongs to that context, never to an ambient pool or process-wide slot.
type callProjection struct{ started atomic.Bool }
type callPreparation struct {
	installed atomic.Bool
	value     atomic.Pointer[m3flow.SQLBase]
}

// WithCallProjectionSQL pairs one serving acquirer with the same base
// installed by withBaseSQL. Apply once before composing the signed profile.
// The base is published only after all prior installation hooks succeed.
// CallChatAcquirer consumes the slot once, after its inner Prepare returns.
func WithCallProjectionSQL(base BaseSQL, calls CallSQL) (BaseSQL, CallSQL, error) {
	install := base.Install
	if install == nil || calls.projection != nil {
		return BaseSQL{}, CallSQL{}, errChatUnavailable
	}
	slot := new(callProjection)
	base.Install = func(ctx context.Context, issuer *DomainIssuer, clean DomainCleanup) error {
		if !chatContextLive(ctx) || issuer == nil || issuer.base == nil || clean == nil {
			return errChatUnavailable
		}
		turn, _ := ctx.Value(slot).(*callPreparation)
		if turn == nil || !turn.installed.CompareAndSwap(false, true) {
			return errChatUnavailable
		}
		bound := issuer.base
		if install(ctx, issuer, clean) != nil || issuer.base != bound || !chatContextLive(ctx) {
			return errChatUnavailable
		}
		turn.value.Store(bound)
		return nil
	}
	calls.projection = slot
	return base, calls, nil
}
