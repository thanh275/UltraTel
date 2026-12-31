package rtc

import (
	"reflect"
	"sync"
	"time"

	c "ultratel.local/chat/internal/chatcore"
)

// MediaAdapter owns the authenticated media connection. Install synchronously
// replaces the binding's connection and must atomically recheck the exact route,
// peer approval for direct, relay authentication where used, end-to-end
// protection, readiness and expiry at connection time. It must stop media on
// expiry or loss of protection, never downgrade, and keep keys out of this API.
// DropThrough is synchronous and idempotent, including after partial installs,
// and must leave all epochs above the fence untouched.
type MediaAdapter interface {
	Install(Grant) error
	DropThrough(Fence) error
}

// TransportResolver reads the live actor, seat authority and trusted adapter
// capabilities for the binding on every call.
type TransportResolver func(Binding) (c.Actor, Authority, Capabilities, error)

// Transport serializes admission and teardown. Resolver and adapter callbacks
// run under its mutex and must not reenter Transport or wait for a call into it.
type Transport struct {
	mu      sync.Mutex
	adapter MediaAdapter
	resolve TransportResolver
	live    map[Binding]Grant
	floor   map[Binding]uint64
}

var _ Gate = (*Transport)(nil)

func NewTransport(adapter MediaAdapter, resolve TransportResolver) (*Transport, error) {
	if adapter == nil || resolve == nil {
		return nil, c.Unavailable
	}
	// An interface can contain a typed nil adapter.
	v := reflect.ValueOf(adapter)
	switch v.Kind() {
	case reflect.Chan, reflect.Func, reflect.Map, reflect.Ptr, reflect.Slice:
		if v.IsNil() {
			return nil, c.Unavailable
		}
	}
	return &Transport{
		adapter: adapter,
		resolve: resolve,
		live:    make(map[Binding]Grant),
		floor:   make(map[Binding]uint64),
	}, nil
}

func (t *Transport) ready() bool {
	return t != nil && t.adapter != nil && t.resolve != nil && t.live != nil && t.floor != nil
}

func (t *Transport) dropLocked(f Fence) error {
	b := f.Binding
	if f.Through > t.floor[b] {
		t.floor[b] = f.Through
	}
	f.Through = t.floor[b]
	if t.live[b].Epoch <= f.Through {
		delete(t.live, b)
	}
	// A local fence is not a teardown receipt. Always retry at the adapter.
	return t.adapter.DropThrough(f)
}

func (t *Transport) Drop(f Fence) error {
	if !t.ready() {
		return c.Unavailable
	}
	if f.Binding == (Binding{}) || f.Through == 0 {
		return c.Invalid
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.dropLocked(f)
}

func (t *Transport) rejectLocked(g Grant, cause error) error {
	if err := t.dropLocked(Revoke(g)); err != nil {
		return err
	}
	return cause
}

func (t *Transport) validateLocked(g Grant) (c.Actor, Authority, Capabilities, error) {
	a, s, k, err := t.resolve(g.Binding)
	if err == nil {
		a.At = time.Now()
		err = g.Validate(a, s, k)
	}
	return a, s, k, err
}

func (t *Transport) Permit(g Grant) error {
	if !t.ready() {
		return c.Unavailable
	}
	if g.Binding == (Binding{}) || g.Epoch == 0 {
		return c.Invalid
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	b := g.Binding
	current := t.live[b]
	if g.Epoch <= t.floor[b] || g.Epoch < current.Epoch ||
		g.Epoch == current.Epoch && g != current && !g.Issued.After(current.Issued) {
		return t.rejectLocked(g, c.Stale)
	}
	if _, _, _, err := t.validateLocked(g); err != nil {
		return t.rejectLocked(g, err)
	}
	if g == current {
		return nil
	}
	if err := t.adapter.Install(g); err != nil {
		return t.rejectLocked(g, err)
	}
	if !time.Now().Before(g.Until) {
		return t.rejectLocked(g, c.Denied)
	}
	t.live[b] = g
	return nil
}

// AdmitTrack checks the grant and measurements from the authenticated channel.
// A track policy rejection alone does not revoke an otherwise valid connection.
func (t *Transport) AdmitTrack(g Grant, v Metrics, track Track) error {
	if !t.ready() {
		return c.Unavailable
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if g.Epoch <= t.floor[g.Binding] || t.live[g.Binding] != g {
		return c.Stale
	}
	a, s, k, err := t.validateLocked(g)
	if err != nil {
		return t.rejectLocked(g, err)
	}
	return PermitTrack(a, s, k, g, v, track)
}
