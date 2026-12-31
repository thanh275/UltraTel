// N: metric_frame.go
package inbox

import (
	"bytes"
	"context"
	"sync"
	"time"

	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/metricwire"
	r "ultratel.local/chat/m5runtime"
)

// The owner provisions these independently of the receiving channel.
// Close done permanently on withdrawal; cancel the owner's lifetime too.
type metricFrameGrant struct {
	pin        r.MetricPin
	generation uint64
	expires    time.Time
	done       <-chan struct{}
}

// Receive exactly one complete frame. Reject oversize before buffering;
// never truncate, retain dst or derive identity from the payload.
// Return the actual length, authenticated peer and session generation,
// and an ACK bound exclusively to this frame and session.
// At delivery and ACK the channel must independently enforce revocation,
// generation, cancellation and the supplied deadline. Never retry or replay.
type metricFrameReceive func(context.Context, []byte) (
	MetricPeer, uint64, int, func(context.Context) error, error,
)

// The authenticated session supplies no pin or verification key.
type metricFrameSession struct {
	peer       MetricPeer
	generation uint64
	expires    time.Time
	done       <-chan struct{}
	receive    metricFrameReceive
}

// Do not expose the parent context, its values or cancellation cause.
type metricFrameContext struct {
	deadline time.Time
	done     <-chan struct{}
	err      func() error
}

func (v metricFrameContext) Deadline() (time.Time, bool) { return v.deadline, true }
func (v metricFrameContext) Done() <-chan struct{}       { return v.done }
func (metricFrameContext) Value(any) any                 { return nil }

func (v metricFrameContext) Err() error { return v.err() }

func (v metricFrameContext) usable() bool {
	return v.Err() == nil && time.Now().Before(v.deadline)
}

func metricFrameLive(done <-chan struct{}, expires time.Time) bool {
	if done == nil || !time.Now().Before(expires) {
		return false
	}
	select {
	case <-done:
		return false
	default:
		return true
	}
}

func metricFrameBound(ctx context.Context, limit time.Time) (metricFrameContext, bool) {
	if ctx == nil || ctx.Err() != nil {
		return metricFrameContext{}, false
	}
	deadline, ok := ctx.Deadline()
	// Only pass through a deadline actually enforced by the parent.
	// Do not offer a shorter lease than the configured receive budget.
	if !ok || ctx.Done() == nil || deadline.After(limit) {
		return metricFrameContext{}, false
	}
	v := metricFrameContext{
		deadline: deadline,
		done:     ctx.Done(),
		err:      ctx.Err,
	}
	return v, v.usable()
}

func metricFramePull(g metricFrameGrant, session metricFrameSession) MetricPull {
	expected := MetricPeer{
		Environment: g.pin.Environment,
		Source:      g.pin.Source,
		Name:        g.pin.Name,
	}
	limit := g.expires
	if session.expires.Before(limit) {
		limit = session.expires
	}
	live := func() bool {
		return metricFrameLive(g.done, g.expires) &&
			metricFrameLive(session.done, session.expires)
	}

	return func(ctx context.Context, dst []byte) (MetricPeer, int, func(context.Context) error, error) {
		if len(dst) != metricwire.MaxPacket {
			return MetricPeer{}, 0, nil, c.Invalid
		}
		one, ok := metricFrameBound(ctx, limit)
		if !ok || !live() || !one.usable() {
			return MetricPeer{}, 0, nil, c.Unavailable
		}

		buf := dst[:metricwire.MaxPacket:metricwire.MaxPacket]
		peer, generation, n, receipt, err := session.receive(one, buf)
		if !live() || !one.usable() || err != nil || receipt == nil {
			clear(buf)
			return MetricPeer{}, 0, nil, c.Unavailable
		}
		if peer != expected || generation != g.generation {
			clear(buf)
			return MetricPeer{}, 0, nil, c.Denied
		}
		if n < 1 || n > metricwire.MaxPacket {
			clear(buf)
			return MetricPeer{}, 0, nil, c.Invalid
		}

		// Claim once before entering external code, including failed attempts.
		// F1 alone invokes this closure after Feed.Submit succeeds.
		var claim sync.Once
		ack := func(ctx context.Context) error {
			won := false
			claim.Do(func() { won = true })
			if !won {
				return c.Unavailable
			}
			out, ok := metricFrameBound(ctx, one.deadline)
			if !ok || !live() || !one.usable() || !out.usable() {
				return c.Unavailable
			}
			err := receipt(out)
			if !live() || !one.usable() || !out.usable() || err != nil {
				return c.Unavailable
			}
			return nil
		}

		if !live() || !one.usable() {
			clear(buf)
			return MetricPeer{}, 0, nil, c.Unavailable
		}
		return expected, n, ack, nil
	}
}

// The private D1 owner binds F0 notifications to these exact sessions.
// Provision once; replace the entire lifetime on any session rotation.
func runMetricFrames(ctx context.Context, s *metricReadiness, p metricProvision,
	grants [17]metricFrameGrant, sessions [17]metricFrameSession, sink metricSink) error {
	if ctx == nil || s == nil || s.self != s || sink == nil || len(p.ports) != 0 {
		return c.Invalid
	}
	if ctx.Err() != nil {
		return c.Unavailable
	}

	names := externalNames()
	allowed := make(map[string]bool, len(names))
	for _, name := range names {
		allowed[name] = true
	}

	pins := make(map[string]metricFrameGrant, len(names))
	for _, g := range grants {
		name := g.pin.Name
		if !allowed[name] || g.pin.Environment != p.owner.Service.Environment ||
			!g.pin.Valid() || g.generation == 0 || !metricFrameLive(g.done, g.expires) {
			return c.Denied
		}
		if _, exists := pins[name]; exists {
			return c.Denied
		}
		g.pin.Key = bytes.Clone(g.pin.Key)
		pins[name] = g
	}

	ends := make(map[string]metricFrameSession, len(names))
	for _, session := range sessions {
		name := session.peer.Name
		g, ok := pins[name]
		if !ok || session.receive == nil ||
			session.peer.Environment != g.pin.Environment ||
			session.peer.Source != g.pin.Source ||
			session.generation == 0 || session.generation != g.generation ||
			!metricFrameLive(session.done, session.expires) {
			return c.Denied
		}
		if _, exists := ends[name]; exists {
			return c.Denied
		}
		ends[name] = session
	}

	ports := make(map[string]metricPort, len(names))
	for _, name := range names {
		g, pinned := pins[name]
		session, bound := ends[name]
		if !pinned || !bound || !metricFrameLive(g.done, g.expires) ||
			!metricFrameLive(session.done, session.expires) {
			return c.Denied
		}
		ports[name] = metricPort{
			pin:  g.pin,
			pull: metricFramePull(g, session),
		}
	}
	p.ports = ports
	return s.run(ctx, p, sink)
}
