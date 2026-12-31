// N: metric_frame_session.go
package inbox

import (
	"bytes"
	"context"
	"time"

	c "ultratel.local/chat/internal/chatcore"
)

// Install and detach synchronously, without waiting for a successful offer.
// A non-nil detach belongs to the caller even when installation fails.
type metricFrameInstall func(notify func() bool) (detach func(), err error)

// Supplied by the authenticated session, independently of the owner's grant.
type metricFrameSignal struct {
	peer       MetricPeer
	generation uint64
	expires    time.Time
	done       <-chan struct{}
	install    metricFrameInstall
}

// Capture only the lifetime gates and the fixed readiness operation.
func metricFrameNotify(life metricFrameContext, grantDone, sessionDone <-chan struct{},
	grantExpires, sessionExpires time.Time, offer func() bool) func() bool {
	return func() bool {
		return life.usable() &&
			metricFrameLive(grantDone, grantExpires) &&
			metricFrameLive(sessionDone, sessionExpires) &&
			offer()
	}
}

func metricFrameAuthorize(life metricFrameContext, budget time.Duration, authorize metricGrant) error {
	if !life.usable() {
		return c.Unavailable
	}
	ctx, cancel := context.WithTimeout(life, budget)
	defer cancel()
	one, ok := metricFrameBound(ctx, life.deadline)
	if !ok {
		return c.Unavailable
	}
	if err := authorize(one); err != nil {
		return c.Denied
	}
	if !one.usable() || !life.usable() {
		return c.Unavailable
	}
	return nil
}

// The private owner must cancel ctx concurrently with any withdrawal or
// session loss. Rotation requires a new lifetime and a complete new set.
func runMetricFrameSession(ctx context.Context, p metricProvision,
	grants [17]metricFrameGrant, sessions [17]metricFrameSession,
	signals [17]metricFrameSignal, sink metricSink) error {
	if ctx == nil || ctx.Done() == nil || sink == nil ||
		p.authorize == nil || p.observe != nil || len(p.ports) != 0 ||
		p.gap <= 0 || p.budget <= 0 ||
		p.cadence.Delay < time.Second || p.cadence.Budget < time.Second {
		return c.Invalid
	}
	if ctx.Err() != nil {
		return c.Unavailable
	}
	service := p.owner.Service
	if service.DB == nil || p.metadata.DB != service.DB ||
		p.metadata.Environment != service.Environment ||
		p.zone == nil || p.zone == time.Local || p.metadata.Location != p.zone {
		return c.Denied
	}
	p.ports = nil

	names := externalNames()
	index := make(map[string]int, len(names))
	for i, name := range names {
		if _, exists := index[name]; exists || name == "" {
			return c.Denied
		}
		index[name] = i
	}

	var pins [17]metricFrameGrant
	var ends [17]metricFrameSession
	var hooks [17]metricFrameSignal
	var limit time.Time
	for _, g := range grants {
		i, ok := index[g.pin.Name]
		if !ok || pins[i].generation != 0 ||
			g.pin.Environment != service.Environment ||
			g.generation == 0 || !metricFrameLive(g.done, g.expires) {
			return c.Denied
		}
		g.pin.Key = bytes.Clone(g.pin.Key)
		if !g.pin.Valid() {
			return c.Denied
		}
		pins[i] = g
		if limit.IsZero() || g.expires.Before(limit) {
			limit = g.expires
		}
	}

	for _, session := range sessions {
		i, ok := index[session.peer.Name]
		if !ok || ends[i].receive != nil || session.receive == nil {
			return c.Denied
		}
		g := pins[i]
		expected := MetricPeer{
			Environment: g.pin.Environment,
			Source:      g.pin.Source,
			Name:        g.pin.Name,
		}
		if session.peer != expected || session.generation != g.generation ||
			!metricFrameLive(session.done, session.expires) {
			return c.Denied
		}
		ends[i] = session
		if session.expires.Before(limit) {
			limit = session.expires
		}
	}

	for _, signal := range signals {
		i, ok := index[signal.peer.Name]
		if !ok || hooks[i].install != nil || signal.install == nil {
			return c.Denied
		}
		session := ends[i]
		if signal.peer != session.peer ||
			signal.generation != session.generation ||
			signal.done != session.done ||
			!signal.expires.Equal(session.expires) ||
			!metricFrameLive(signal.done, signal.expires) {
			return c.Denied
		}
		hooks[i] = signal
	}

	parent, cancel := context.WithDeadline(ctx, limit)
	defer cancel()
	life, ok := metricFrameBound(parent, limit)
	if !ok {
		return c.Unavailable
	}

	live := func() bool {
		if !life.usable() {
			return false
		}
		for i := range names {
			g, session := pins[i], ends[i]
			if !metricFrameLive(g.done, g.expires) ||
				!metricFrameLive(session.done, session.expires) {
				return false
			}
		}
		return life.usable()
	}

	s, bindings := newMetricReadiness()
	var detach [17]func()
	defer func() {
		s.stop()
		cancel()
		for i := len(detach) - 1; i >= 0; i-- {
			if detach[i] != nil {
				detach[i]()
			}
		}
	}()

	var offers [17]func() bool
	for _, binding := range bindings {
		i, found := index[binding.name]
		if !found || offers[i] != nil || binding.notify == nil {
			return c.Denied
		}
		offers[i] = binding.notify
	}
	for i, name := range names {
		if pins[i].pin.Name != name || ends[i].receive == nil ||
			hooks[i].install == nil || offers[i] == nil {
			return c.Denied
		}
	}
	if !live() {
		return c.Unavailable
	}

	for i := range names {
		if err := metricFrameAuthorize(life, p.budget, p.authorize); err != nil {
			return err
		}
		if !live() {
			return c.Unavailable
		}
		g, session := pins[i], ends[i]
		notify := metricFrameNotify(life, g.done, session.done,
			g.expires, session.expires, offers[i])
		remove, err := hooks[i].install(notify)
		detach[i] = remove
		if err != nil || remove == nil || !live() {
			return c.Unavailable
		}
	}

	return runMetricFrames(life, s, p, pins, ends, sink)
}
