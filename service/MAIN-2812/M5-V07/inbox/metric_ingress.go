package inbox

import (
	"context"
	"sync"
	"time"

	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/metricwire"
)

// Peer comes from the authenticated channel, never from the JSON payload.
type MetricPeer struct{ Environment, Source, Name string }

// Bound the frame before buffering. Never truncate or retain dst. ACK belongs
// to this frame and session only. Pull and ACK must honor the context and must
// never call Stop synchronously; the supervisor owns shutdown and revocation.
type MetricPull func(ctx context.Context, dst []byte) (peer MetricPeer, n int, ack func(context.Context) error, err error)

type MetricIngress interface {
	Receive(context.Context, string) error
	Stop()
}
type metricLane struct {
	peer   MetricPeer
	pull   MetricPull
	next   time.Time
	cancel context.CancelFunc
}
type metricIngress struct {
	mu          sync.Mutex
	wg          sync.WaitGroup
	feed        *Feed
	lanes       map[string]*metricLane
	gap, budget time.Duration
}

func NewMetricIngress(f *Feed, ports map[string]MetricPull, gap, budget time.Duration) (MetricIngress, error) {
	if f == nil || f.slots == nil || len(f.pins) == 0 || len(f.pins) > len(metricwire.External()) || len(ports) != len(f.pins) || gap <= 0 || budget <= 0 {
		return nil, c.Invalid
	}
	g := &metricIngress{feed: f, lanes: make(map[string]*metricLane), gap: gap, budget: budget}
	for name, p := range f.pins {
		if !p.Valid() || p.Name != name || ports[name] == nil {
			return nil, c.Denied
		}
		g.lanes[name] = &metricLane{peer: MetricPeer{p.Environment, p.Source, name}, pull: ports[name]}
	}
	return g, nil
}

// Only D1 selects name. Success means buffered locally, not DB persistence.
func (g *metricIngress) Receive(ctx context.Context, name string) error {
	if ctx == nil || len(name) == 0 || len(name) > 96 {
		return c.Invalid
	}
	g.mu.Lock()
	l, f := g.lanes[name], g.feed
	if l == nil {
		g.mu.Unlock()
		return c.Denied
	}
	now := time.Now()
	if ctx.Err() != nil || l.cancel != nil || now.Before(l.next) {
		g.mu.Unlock()
		return c.Unavailable
	}
	one, cancel := context.WithTimeout(ctx, g.budget)
	l.cancel, l.next = cancel, now.Add(g.gap)
	g.wg.Add(1)
	g.mu.Unlock()
	defer func() {
		cancel()
		g.mu.Lock()
		l.cancel = nil
		g.mu.Unlock()
		g.wg.Done()
	}()
	var buf [metricwire.MaxPacket]byte
	peer, n, ack, err := l.pull(one, buf[:])
	if err != nil || one.Err() != nil || ack == nil {
		return c.Unavailable
	}
	if peer != l.peer {
		return c.Denied
	}
	if n < 1 || n > metricwire.MaxPacket {
		return c.Invalid
	}
	if err := f.Submit(one, l.peer.Name, buf[:n]); err != nil {
		return err
	}
	if one.Err() != nil || ack(one) != nil || one.Err() != nil {
		return c.Unavailable
	}
	return nil
}

func (g *metricIngress) Stop() {
	g.mu.Lock()
	for _, l := range g.lanes {
		if l.cancel != nil {
			l.cancel()
		}
	}
	g.lanes, g.feed = nil, nil
	g.mu.Unlock()
	g.wg.Wait()
}
