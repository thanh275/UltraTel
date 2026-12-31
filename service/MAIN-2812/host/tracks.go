package host

import (
	"context"
	"sync"

	"ultratel.local/chat/internal/rtc"
	r "ultratel.local/chat/m5runtime"
)

// TrackSubscription owns the atomic forwarding gate on the authenticated
// channel. Supply only the exact live installed grant, actual measurements and
// observed track source and height. Never invoke check during registration,
// from Install, DropThrough or the resolver, or reentrantly. Require one fresh
// successful check per frame. Before forwarding, atomically recheck the same
// channel, grant, epoch, authority, lease and registration. Stop immediately
// on cancellation, revocation or detach. Return a synchronous detach function
// for this registration, including on partial failure.
type TrackSubscription func(check func(g rtc.Grant, m rtc.Metrics, t rtc.Track) error) (detach func(), err error)

type trackAdapter struct {
	mu        sync.Mutex
	ctx       context.Context
	media     rtc.MediaAdapter
	subscribe TrackSubscription
	used      bool
	active    bool
	early     bool
}

var _ r.TrackAdapter = (*trackAdapter)(nil)

func (a *trackAdapter) live() bool {
	if a == nil {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.active && mediaContextLive(a.ctx)
}

func (a *trackAdapter) BindTrackCheck(check func(rtc.Grant, rtc.Metrics, rtc.Track) error) (func(), error) {
	if a == nil || check == nil || a.ctx == nil || a.media == nil || a.subscribe == nil || !mediaContextLive(a.ctx) {
		return nil, errMediaAdapter
	}
	a.mu.Lock()
	if a.used {
		a.mu.Unlock()
		return nil, errMediaAdapter
	}
	a.used = true
	a.mu.Unlock()

	detach, err := a.subscribe(func(g rtc.Grant, m rtc.Metrics, t rtc.Track) error {
		a.mu.Lock()
		if !a.active {
			a.early = true
			a.mu.Unlock()
			return errMediaAdapter
		}
		a.mu.Unlock()
		if !mediaContextLive(a.ctx) {
			return errMediaAdapter
		}
		if err := check(g, m, t); err != nil {
			return err
		}
		if !a.live() {
			return errMediaAdapter
		}
		return nil
	})
	a.mu.Lock()
	if err != nil || detach == nil || a.early || !mediaContextLive(a.ctx) {
		a.mu.Unlock()
		if detach != nil {
			detach()
		}
		return nil, errMediaAdapter
	}
	a.active = true
	a.mu.Unlock()

	stop := func() {
		a.mu.Lock()
		if !a.active {
			a.mu.Unlock()
			return
		}
		a.active = false
		a.mu.Unlock()
		detach()
	}
	cancelStop := context.AfterFunc(a.ctx, stop)
	return func() {
		cancelStop()
		stop()
	}, nil
}

func (a *trackAdapter) Install(g rtc.Grant) error {
	if !a.live() {
		return errMediaAdapter
	}
	err := a.media.Install(g)
	if !a.live() {
		if dropErr := a.media.DropThrough(rtc.Revoke(g)); dropErr != nil {
			return dropErr
		}
		return errMediaAdapter
	}
	return err
}

func (a *trackAdapter) DropThrough(f rtc.Fence) error {
	if a == nil || a.media == nil {
		return errMediaAdapter
	}
	return a.media.DropThrough(f)
}

// BindCalls configures the supervisor's exclusive media adapter and resolver.
func BindCalls(ctx context.Context, services *r.ChatServices, origins Origins, env string, resolve rtc.TransportResolver, ports MediaPorts, subscribe TrackSubscription) error {
	if services == nil || services.Adapter != nil || services.Resolver != nil || subscribe == nil {
		return errMediaAdapter
	}
	media, err := NewCallAdapter(ctx, origins, env, resolve, ports)
	if err != nil {
		return err
	}
	if ctx.Done() == nil || !mediaContextLive(ctx) {
		return errMediaAdapter
	}
	services.Resolver = resolve
	services.Adapter = &trackAdapter{ctx: ctx, media: media, subscribe: subscribe}
	return nil
}
