package m5runtime

import (
	"context"
	"net/netip"
	"sync"
	"time"
)

// RunWithEvents runs one trusted host from inbox.NewEntryHost or NewChatHost
// exactly once. The trusted caller may supply one non-nil control worker,
// must release its hooks and must cancel ctx on revocation. The control worker,
// next and providers must honor cancellation, unblock promptly and maintain
// live fences through handoff. Any worker return cancels all workers. Starting
// the event worker does not imply listener readiness. Policy and privileged
// services run independently.
func (h *ChatHost) RunWithEvents(ctx context.Context, d ChatDeliveries, next ChatNext, controls ...func(context.Context) error) error {
	if nilChatPort(ctx) || ctx.Done() == nil {
		return unavailable
	}
	failure := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		return unavailable
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(controls) > 1 || (len(controls) == 1 && controls[0] == nil) {
		return failure()
	}
	if h == nil || !h.Catalog.validAt(time.Now()) || h.PolicyDB == nil || h.ChatDB == nil ||
		h.PolicyDB == h.ChatDB || h.Feed == nil || h.Feed != h.ownedFeed || h.Services.Feed != nil ||
		h.Consume == nil || h.Load == nil || h.Replay == nil || h.Open == nil || h.Verify == nil ||
		!h.Services.configuredWithoutFeed() || nilChatPort(h.TLS.PrivateKey) ||
		next == nil || !d.configured(h) {
		return failure()
	}
	channel, err := PolicyChannel(h.PolicyDB, h.OwnerOrigin, h.PublicOrigin, h.Catalog)
	if err != nil || channel.Service.Environment != d.Environment {
		return failure()
	}
	owner, public, err := channel.check()
	if err != nil {
		return failure()
	}
	if _, err := certConfig(h.TLS, public, owner); err != nil {
		return failure()
	}
	ep, err := netip.ParseAddrPort(h.Addr)
	if err != nil || ep.Port() < 1 || ep.Addr().Zone() != "" || !ep.Addr().IsLoopback() || ep.String() != h.Addr {
		return failure()
	}
	worker, cancel := context.WithDeadline(ctx, h.Catalog.until)
	defer cancel()
	if worker.Err() != nil || !h.Catalog.validAt(time.Now()) {
		return failure()
	}
	var wg sync.WaitGroup
	wg.Add(2 + len(controls))
	go func() {
		defer wg.Done()
		defer cancel()
		h.Run(worker)
	}()
	go func() {
		defer wg.Done()
		defer cancel()
		h.RunEvents(worker, d, next)
	}()
	if len(controls) == 1 {
		control := controls[0]
		go func() {
			defer wg.Done()
			defer cancel()
			if worker.Err() != nil || !h.Catalog.validAt(time.Now()) {
				return
			}
			control(worker)
		}()
	}
	wg.Wait()
	return failure()
}
