// N: metric_host.go
package inbox

import (
	"bytes"
	"context"
	"sync/atomic"
	"time"

	c "ultratel.local/chat/internal/chatcore"
	r "ultratel.local/chat/m5runtime"
)

// MetricGrantInput is manually provisioned by the independent private
// supervisor. Never obtain a pin from a session or a received frame.
type MetricGrantInput struct {
	Pin        r.MetricPin
	Generation uint64
	Expires    time.Time
	Done       <-chan struct{}
}

// MetricSessionInput identifies an authenticated session. Receive must bound
// one complete frame before buffering, never retain dst, and return its actual
// identity, generation, length and frame-specific ACK. Receive and ACK must
// independently enforce cancellation, expiry, generation and revocation.
type MetricSessionInput struct {
	Peer       MetricPeer
	Generation uint64
	Expires    time.Time
	Done       <-chan struct{}
	Receive    func(context.Context, []byte) (MetricPeer, uint64, int, func(context.Context) error, error)
}

// MetricSignalInput belongs to the exact authenticated session. Install and
// detach synchronously without waiting for an offer. Return any acquired
// detach function even on failure and honor expiry and revocation.
type MetricSignalInput struct {
	Peer       MetricPeer
	Generation uint64
	Expires    time.Time
	Done       <-chan struct{}
	Install    func(notify func() bool) (detach func(), err error)
}

// MetricAggregate is a private persistence summary in canonical external slot
// order. It is not a reading, receipt, completion proof or other evidence.
type MetricAggregate struct {
	Incomplete     bool
	LocalCommitted int
	External       [17]string
}

// MetricHost is provisioned manually by the private supervisor. Authorize must
// check the live independent owner grant. All callbacks must honor cancellation,
// expiry and revocation and must never wait for host shutdown.
type MetricHost struct {
	Owner     r.Channel
	Metadata  r.Metadata
	Zone      *time.Location
	Gap       time.Duration
	Budget    time.Duration
	Cadence   Cadence
	Authorize func(context.Context) error
	Grants    [17]MetricGrantInput
	Sessions  [17]MetricSessionInput
	Signals   [17]MetricSignalInput
	Observe   func(context.Context, MetricAggregate) error

	run func(context.Context) error
}

// NewMetricHost freezes a complete provision for one blocking Run. Rotation
// requires a new host with a complete independently provisioned set.
func NewMetricHost(in MetricHost) (*MetricHost, error) {
	if in.Authorize == nil || in.Observe == nil || in.Gap <= 0 || in.Budget <= 0 ||
		in.Cadence.Delay < time.Second || in.Cadence.Budget < time.Second {
		return nil, c.Invalid
	}
	s := in.Owner.Service
	if s.DB == nil || in.Metadata.DB != s.DB || in.Metadata.Environment != s.Environment ||
		in.Zone == nil || in.Zone == time.Local || in.Metadata.Location != in.Zone {
		return nil, c.Denied
	}
	p := metricProvision{
		owner: in.Owner, metadata: in.Metadata, zone: in.Zone,
		gap: in.Gap, budget: in.Budget, cadence: in.Cadence, authorize: in.Authorize,
	}
	var grants [17]metricFrameGrant
	var sessions [17]metricFrameSession
	var signals [17]metricFrameSignal
	var limit time.Time
	names := externalNames()
	index := make(map[string]int, len(names))
	for i, name := range names {
		if _, found := index[name]; found || name == "" || i >= len(grants) {
			return nil, c.Denied
		}
		index[name] = i
	}
	for _, g := range in.Grants {
		i, ok := index[g.Pin.Name]
		if !ok || grants[i].generation != 0 || g.Generation == 0 ||
			g.Pin.Environment != s.Environment || !metricFrameLive(g.Done, g.Expires) {
			return nil, c.Denied
		}
		g.Pin.Key = bytes.Clone(g.Pin.Key)
		if !g.Pin.Valid() {
			return nil, c.Denied
		}
		grants[i] = metricFrameGrant{pin: g.Pin, generation: g.Generation, expires: g.Expires, done: g.Done}
		if limit.IsZero() || g.Expires.Before(limit) {
			limit = g.Expires
		}
	}
	for _, v := range in.Sessions {
		i, ok := index[v.Peer.Name]
		if !ok || sessions[i].receive != nil || v.Receive == nil {
			return nil, c.Denied
		}
		g := grants[i]
		if v.Peer.Environment != g.pin.Environment || v.Peer.Source != g.pin.Source ||
			v.Generation != g.generation || !metricFrameLive(v.Done, v.Expires) {
			return nil, c.Denied
		}
		sessions[i] = metricFrameSession{peer: v.Peer, generation: v.Generation, expires: v.Expires, done: v.Done, receive: v.Receive}
	}
	for _, v := range in.Signals {
		i, ok := index[v.Peer.Name]
		if !ok || signals[i].install != nil || v.Install == nil {
			return nil, c.Denied
		}
		end := sessions[i]
		if v.Peer != end.peer || v.Generation != end.generation || v.Done != end.done ||
			!v.Expires.Equal(end.expires) || !metricFrameLive(v.Done, v.Expires) {
			return nil, c.Denied
		}
		signals[i] = metricFrameSignal{peer: v.Peer, generation: v.Generation, expires: v.Expires, done: v.Done, install: v.Install}
	}
	observe := in.Observe
	sink := func(ctx context.Context, d metricDigest) error {
		out := MetricAggregate{Incomplete: d.incomplete, LocalCommitted: d.localCommitted}
		for i, state := range d.external {
			switch state {
			case metricUnreported:
				out.External[i] = "unreported"
			case metricRecorded:
				out.External[i] = "recorded"
			case metricUnavailable:
				out.External[i] = "unavailable"
			default:
				return c.Invalid
			}
		}
		if err := observe(ctx, out); err != nil {
			if err == ctx.Err() {
				return err
			}
			return c.Unavailable
		}
		return nil
	}
	// Copies of the host share the same claim and frozen provision.
	var used atomic.Bool
	return &MetricHost{run: func(ctx context.Context) error {
		if !used.CompareAndSwap(false, true) {
			return c.Unavailable
		}
		if ctx == nil || ctx.Done() == nil {
			return c.Invalid
		}
		life, cancel := context.WithDeadline(ctx, limit)
		defer cancel()
		return runMetricFrameSession(life, p, grants, sessions, signals, sink)
	}}, nil
}

// Run blocks for one cancellable lifetime. The supervisor must permanently
// close the affected Done channel and concurrently cancel ctx on any grant
// withdrawal, session loss or rotation.
func (h *MetricHost) Run(ctx context.Context) error {
	if h == nil || h.run == nil {
		return c.Invalid
	}
	return h.run(ctx)
}
