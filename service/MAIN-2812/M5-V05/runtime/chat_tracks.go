package m5runtime

import (
	"context"
	"sync"
	"time"

	"ultratel.local/chat/internal/m4flow"
	"ultratel.local/chat/internal/rtc"
)

// TrackAdapter owns one exclusive check registration. The same adapter that
// installs grants must synchronously check every track on the exact authenticated
// installed channel using its actual grant, measured stats and observed source
// and height, never user input or estimates. Deny without a registration or on
// any failure. Never cache decisions. Before forwarding, atomically recheck the
// same channel, registration, epoch, grant and authority. Stop immediately on
// revocation, cancellation or unregister.
//
// Hold no adapter locks across a check. Never invoke it during registration,
// from Install, DropThrough or the resolver, or reentrantly. A non-nil stop
// detaches only this registration, including after a partial registration.
type TrackAdapter interface {
	rtc.MediaAdapter
	BindTrackCheck(func(rtc.Grant, rtc.Metrics, rtc.Track) error) (stop func(), err error)
}

func bindChatTracks(ctx context.Context, adapter TrackAdapter, ledger *m4flow.Ledger, catalog *CatalogTrust, environment string) (func(), error) {
	if nilChatPort(ctx) || nilChatPort(adapter) || ledger == nil || catalog == nil || environment == "" {
		return nil, unavailable
	}
	valid := func(now time.Time) bool {
		return ctx.Err() == nil && catalog.environment == environment && catalog.validAt(now)
	}
	if !valid(time.Now()) {
		return nil, unavailable
	}
	ctx, cancel := context.WithCancel(ctx)
	var mu sync.Mutex
	var pending sync.WaitGroup
	var bound, early bool
	check := func(g rtc.Grant, stats rtc.Metrics, track rtc.Track) error {
		mu.Lock()
		if !bound {
			early = true
			mu.Unlock()
			return unavailable
		}
		pending.Add(1)
		mu.Unlock()
		defer pending.Done()

		live := func() bool {
			now := time.Now()
			return !now.Before(g.Issued) && now.Before(g.Until) && valid(now)
		}
		if _, err := rtc.Adapt(stats, track.Source == "camera"); err != nil || !live() {
			return unavailable
		}
		if err := ledger.AdmitTrack(g, stats, track); err != nil || !live() {
			return unavailable
		}
		mu.Lock()
		defer mu.Unlock()
		if !bound || ctx.Err() != nil {
			return unavailable
		}
		return nil
	}
	detach, err := adapter.BindTrackCheck(check)
	stop := func() {
		mu.Lock()
		bound = false
		mu.Unlock()
		cancel()
		if detach != nil {
			detach()
		}
		pending.Wait()
	}
	if err != nil || detach == nil || !valid(time.Now()) {
		return stop, unavailable
	}
	mu.Lock()
	defer mu.Unlock()
	if early || ctx.Err() != nil {
		return stop, unavailable
	}
	bound = true
	return stop, nil
}
