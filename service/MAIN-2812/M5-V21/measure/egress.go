// N1: M5-V21/measure/egress.go
package measure

import (
	"bytes"
	"context"
	"sync"
	"time"

	"ultratel.local/chat/internal/metricwire"
)

// The issuer binds this capability to one authenticated session and slot.
// At frame admission it must atomically enforce the exact pin, generation,
// live grant and deadline. Write one complete frame or fail; never retain,
// reconnect, retry, replay or wait for an ACK. Honor cancellation.
// The session owner MUST call admit exactly once, synchronously at its
// irreversible admission point while its own grant and session are pinned.
// Failure forbids accepting any bytes. No admission callback may escape.
type frameSend func(context.Context, metricwire.Pin, uint64, []byte, func() bool) error

// The issuer closes done permanently on revocation or session loss.
// A replacement session requires a separately provisioned grant.
type frameGrant struct {
	pin        metricwire.Pin
	generation uint64
	expires    time.Time
	done       <-chan struct{}
	send       frameSend
}

type egressLane struct {
	mu      sync.Mutex
	grant   frameGrant
	active  context.CancelFunc
	revoked bool
}

type egress struct {
	supervisor *supervisor
	lanes      map[string]*egressLane
	budget     time.Duration
}

// Expose cancellation and deadline only, never source context values.
type frameContext struct {
	deadline time.Time
	done     <-chan struct{}
	err      func() error
}

func (c frameContext) Deadline() (time.Time, bool) {
	return c.deadline, true
}

func (c frameContext) Done() <-chan struct{} {
	return c.done
}

func (c frameContext) Err() error {
	return c.err()
}

func (c frameContext) Value(any) any {
	return nil
}

func sameEgressPin(a, b metricwire.Pin) bool {
	return a.Valid() && b.Valid() &&
		a.Name == b.Name && a.Source == b.Source &&
		a.Environment == b.Environment && a.MaxAge == b.MaxAge &&
		bytes.Equal(a.Key, b.Key)
}

func (g frameGrant) live() bool {
	if g.send == nil || g.generation == 0 || g.done == nil ||
		!time.Now().Before(g.expires) {
		return false
	}
	select {
	case <-g.done:
		return false
	default:
		return true
	}
}

func newEgress(environment string, metadataDay, day *time.Location,
	config map[string]slotConfig, grants map[string]frameGrant,
	budget time.Duration) (*egress, error) {
	if len(config) != 14 || len(grants) != 14 || budget <= 0 {
		return nil, Unavailable
	}

	e := &egress{
		lanes:  make(map[string]*egressLane, 14),
		budget: budget,
	}
	bound := make(map[string]slotConfig, 14)
	for name, cfg := range config {
		g, ok := grants[name]
		if !ok || cfg.submit != nil || !g.live() ||
			name != cfg.pin.Name || cfg.pin.Environment != environment ||
			!sameEgressPin(cfg.pin, g.pin) {
			return nil, Unavailable
		}
		g.pin.Key = bytes.Clone(g.pin.Key)
		lane := &egressLane{grant: g}
		cfg.submit = lane.submit
		bound[name] = cfg
		e.lanes[name] = lane
	}

	s, err := newSupervisor(environment, metadataDay, day, bound)
	if err != nil {
		return nil, Unavailable
	}
	e.supervisor = s
	return e, nil
}

// One externally scheduled attempt. No implicit schedule or retry.
func (e *egress) dispatch(ctx context.Context, name string) error {
	if e == nil || e.supervisor == nil || ctx == nil ||
		ctx.Err() != nil || e.budget <= 0 {
		return Unavailable
	}
	lane := e.lanes[name]
	if lane == nil {
		return Unavailable
	}

	deadline := time.Now().Add(e.budget)
	if lane.grant.expires.Before(deadline) {
		deadline = lane.grant.expires
	}
	one, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()

	lane.mu.Lock()
	if lane.revoked || lane.active != nil || !lane.grant.live() ||
		one.Err() != nil {
		lane.mu.Unlock()
		return Unavailable
	}
	lane.active = cancel
	lane.mu.Unlock()

	defer func() {
		lane.mu.Lock()
		lane.active = nil
		lane.mu.Unlock()
	}()

	if e.supervisor.dispatch(one, name) != nil || one.Err() != nil {
		return Unavailable
	}
	return nil
}

func (l *egressLane) submit(ctx context.Context, name string, packet []byte) error {
	if l == nil || ctx == nil || ctx.Err() != nil ||
		len(packet) == 0 || len(packet) > metricwire.MaxPacket {
		return Unavailable
	}

	g := l.grant
	deadline, ok := ctx.Deadline()
	if !ok || deadline.After(g.expires) || name != g.pin.Name ||
		!g.live() || !time.Now().Before(deadline) {
		return Unavailable
	}

	frame := bytes.Clone(packet)
	if _, err := metricwire.Open(g.pin, frame); err != nil {
		return Unavailable
	}

	pin := g.pin
	pin.Key = bytes.Clone(pin.Key)
	out := frameContext{deadline: deadline, done: ctx.Done(), err: ctx.Err}

	l.mu.Lock()
	if l.revoked || l.active == nil || !g.live() ||
		out.Err() != nil || !time.Now().Before(deadline) {
		l.mu.Unlock()
		return Unavailable
	}
	l.mu.Unlock()

	// Linearize local revocation against issuer admission without calling
	// the sender under l.mu. Only a claim preceding withdrawal can win.
	closed, admitted, repeated := false, false, false
	admit := func() bool {
		l.mu.Lock()
		defer l.mu.Unlock()
		if closed || admitted {
			repeated = true
			return false
		}
		if l.revoked || l.active == nil || !g.live() ||
			out.Err() != nil || !time.Now().Before(deadline) {
			closed = true
			return false
		}
		admitted = true
		return true
	}
	err := g.send(out, pin, g.generation, frame, admit)
	l.mu.Lock()
	closed = true
	valid := err == nil && admitted && !repeated && !l.revoked && g.live() &&
		out.Err() == nil && time.Now().Before(deadline)
	l.mu.Unlock()
	if !valid {
		l.revoke()
		return Unavailable
	}
	return nil
}

// Irreversible local withdrawal. Never wait for an in-flight callback.
func (l *egressLane) revoke() {
	l.mu.Lock()
	l.revoked = true
	cancel := l.active
	l.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (e *egress) revoke(name string) {
	if e == nil {
		return
	}
	if lane := e.lanes[name]; lane != nil {
		lane.revoke()
	}
}
