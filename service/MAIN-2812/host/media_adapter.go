package host

import (
	"context"
	"errors"
	"reflect"
	"sync"
	"time"

	"ultratel.local/chat/internal/rtc"
)

var errMediaAdapter = errors.New("media adapter unavailable")

// MediaPorts belongs exclusively to the trusted private supervisor. GrantNames
// returns per-epoch identities and a disposable signing key copy. Never send raw
// keys to a device. No callback may reenter Transport or wait for it.
//
// Attach and Peer synchronously authenticate the exact grant, endpoint and route,
// verify readiness and E2EE, require approved direct addresses and authenticated
// TURN, and force relay when required. Attach consumes the token synchronously.
// Neither operation retries. They replace the binding's connection and own it
// independently of the transient request context. The supervisor must monitor
// its lifetime, grant expiry, revocation and E2EE loss and stop media immediately
// even without another callback. These synchronous supervisor protections remain
// mandatory even with the adapter's independent expiry and cancellation checks.
//
// Drop synchronously and idempotently cuts every connection through the fence,
// including partial installations, while preserving all newer epochs.
type MediaPorts struct {
	GrantNames func(context.Context, rtc.Grant) (room, participant, keyID string, signing []byte, err error)
	Attach     func(ctx context.Context, g rtc.Grant, endpoint, turn, token string) error
	Peer       func(ctx context.Context, g rtc.Grant, turn string) error
	Drop       func(f rtc.Fence) error
}

type callAdapter struct {
	mu       sync.Mutex
	lifetime context.Context
	origins  Origins
	resolve  rtc.TransportResolver
	ports    MediaPorts
	floor    map[rtc.Binding]uint64
	live     map[rtc.Binding]rtc.Grant
	stop     map[rtc.Binding]func()
	pending  map[rtc.Binding]uint64
}

// NewCallAdapter binds the supervisor's lifetime and immutable trusted origins.
// The resolver must never reenter Transport or wait for a call into it.
func NewCallAdapter(lifetime context.Context, origins Origins, environment string, resolve rtc.TransportResolver, ports MediaPorts) (rtc.MediaAdapter, error) {
	if lifetime == nil || resolve == nil || ports.GrantNames == nil || ports.Attach == nil || ports.Peer == nil || ports.Drop == nil {
		return nil, errMediaAdapter
	}
	v := reflect.ValueOf(lifetime)
	switch v.Kind() {
	case reflect.Chan, reflect.Func, reflect.Map, reflect.Ptr, reflect.Slice:
		if v.IsNil() {
			return nil, errMediaAdapter
		}
	}
	if err := origins.Validate(environment); err != nil {
		return nil, err
	}
	if !mediaContextLive(lifetime) {
		return nil, errMediaAdapter
	}
	return &callAdapter{
		lifetime: lifetime, origins: origins, resolve: resolve, ports: ports,
		floor: make(map[rtc.Binding]uint64), live: make(map[rtc.Binding]rtc.Grant),
		stop: make(map[rtc.Binding]func()), pending: make(map[rtc.Binding]uint64),
	}, nil
}

func (*callAdapter) MarshalJSON() ([]byte, error) { return nil, errMediaAdapter }

func mediaContextLive(ctx context.Context) bool {
	deadline, bounded := ctx.Deadline()
	return ctx.Err() == nil && (!bounded || time.Now().Before(deadline))
}

func (a *callAdapter) valid(ctx context.Context, g rtc.Grant) bool {
	if !mediaContextLive(ctx) || g.Epoch <= a.floor[g.Binding] {
		return false
	}
	actor, authority, caps, err := a.resolve(g.Binding)
	actor.At = time.Now()
	return err == nil && g.Validate(actor, authority, caps) == nil && mediaContextLive(ctx)
}

func (a *callAdapter) stopLocked(b rtc.Binding) {
	if stop := a.stop[b]; stop != nil {
		delete(a.stop, b)
		stop()
	}
}

func (a *callAdapter) armLocked(g rtc.Grant) bool {
	b := g.Binding
	a.stopLocked(b)
	ctx, cancel := context.WithDeadline(a.lifetime, g.Until)
	stop := context.AfterFunc(ctx, func() {
		a.mu.Lock()
		defer a.mu.Unlock()
		if a.live[b] != g {
			return
		}
		_ = a.dropLocked(rtc.Revoke(g))
	})
	a.stop[b] = func() {
		stop()
		cancel()
	}
	return mediaContextLive(ctx) && mediaContextLive(a.lifetime)
}

func (a *callAdapter) dropLocked(f rtc.Fence) (err error) {
	b := f.Binding
	if f.Through > a.floor[b] {
		a.floor[b] = f.Through
	}
	f.Through = a.floor[b]
	if a.live[b].Epoch <= f.Through {
		a.stopLocked(b)
		delete(a.live, b)
	}
	// Enter the uncertain state before touching the remote adapter. Every
	// failed attempt, including a panic, leaves the effective fence pending.
	a.pending[b] = max(a.pending[b], f.Through)
	defer func() {
		if recover() != nil {
			err = errMediaAdapter
		}
	}()
	if a.ports.Drop(f) != nil {
		return errMediaAdapter
	}
	if f.Through >= a.pending[b] {
		delete(a.pending, b)
	}
	return nil
}

func (a *callAdapter) DropThrough(f rtc.Fence) error {
	if a == nil || f.Binding == (rtc.Binding{}) || f.Through == 0 {
		return errMediaAdapter
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.dropLocked(f)
}

func (a *callAdapter) token(ctx context.Context, g rtc.Grant) (string, error) {
	room, participant, keyID, signing, err := a.ports.GrantNames(ctx, g)
	defer func() {
		for i := range signing {
			signing[i] = 0
		}
	}()
	if err != nil || !a.valid(ctx, g) {
		return "", errMediaAdapter
	}
	return issueLiveKit(ctx, g, room, participant, keyID, signing)
}

func (a *callAdapter) Install(g rtc.Grant) (err error) {
	if a == nil || g.Binding == (rtc.Binding{}) || g.Epoch == 0 {
		return errMediaAdapter
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.pending[g.Binding] != 0 {
		return errMediaAdapter
	}
	defer func() {
		if recover() != nil {
			err = errMediaAdapter
		}
		if err != nil {
			if dropErr := a.dropLocked(rtc.Revoke(g)); dropErr != nil {
				err = dropErr
			}
		}
	}()
	current := a.live[g.Binding]
	if g.Epoch <= a.floor[g.Binding] || g.Epoch < current.Epoch ||
		g.Epoch == current.Epoch && g != current && !g.Issued.After(current.Issued) {
		return errMediaAdapter
	}
	ctx, cancel := context.WithDeadline(a.lifetime, g.Until)
	defer cancel()
	if !a.valid(ctx, g) {
		return errMediaAdapter
	}
	if g == current {
		return nil
	}
	var turn string
	if g.Route == "relay" || g.Route == "sfu-relay" {
		turn = a.origins.TURN
	}
	switch g.Route {
	case "sfu", "sfu-relay":
		token, tokenErr := a.token(ctx, g)
		if tokenErr != nil || !a.valid(ctx, g) {
			return errMediaAdapter
		}
		err = a.ports.Attach(ctx, g, a.origins.RTC, turn, token)
	case "direct", "relay":
		err = a.ports.Peer(ctx, g, turn)
	default:
		return errMediaAdapter
	}
	if err != nil || !a.valid(ctx, g) {
		return errMediaAdapter
	}
	a.live[g.Binding] = g
	if !a.armLocked(g) {
		return errMediaAdapter
	}
	return nil
}
