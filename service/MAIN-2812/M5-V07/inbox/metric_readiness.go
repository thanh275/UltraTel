// N: metric_readiness.go
package inbox

import (
	"context"
	"sync"
	"time"

	c "ultratel.local/chat/internal/chatcore"
)

// D1 distributes each binding only to its authenticated session and slot.
// A true result means rendezvous only, never Receive, ACK or persistence.
type metricReadyBinding struct {
	name   string
	notify func() bool
}

type metricReadyLane struct {
	mu   sync.Mutex
	ch   chan struct{}
	next time.Time
}

// One private owner per session. Never copy or restart this instance.
type metricReadiness struct {
	mu      sync.RWMutex
	self    *metricReadiness
	used    bool
	stopped bool
	cancel  context.CancelFunc
	done    <-chan struct{}
	life    metricLifetime
	lanes   [17]metricReadyLane
}

func newMetricReadiness() (*metricReadiness, [17]metricReadyBinding) {
	s := &metricReadiness{}
	s.self = s
	var bindings [17]metricReadyBinding
	for i, name := range externalNames() {
		lane := &s.lanes[i]
		lane.ch = make(chan struct{})
		bindings[i] = metricReadyBinding{
			name:   name,
			notify: func() bool { return s.offer(lane) },
		}
	}
	return s, bindings
}

// Never wait for shutdown, a competing notification or a receiver.
// F1 alone receives from the lane. No channel is ever closed here.
func (s *metricReadiness) offer(lane *metricReadyLane) bool {
	if !s.mu.TryRLock() {
		return false
	}
	defer s.mu.RUnlock()
	if s.stopped || s.done == nil || !lane.mu.TryLock() {
		return false
	}
	defer lane.mu.Unlock()

	select {
	case <-s.done:
		return false
	default:
	}
	if time.Now().Before(lane.next) {
		return false
	}
	select {
	case lane.ch <- struct{}{}:
		return true
	default:
		return false
	}
}

// F3 has already installed its Receive deadline before entering this pull.
// The later timestamp is conservative even when grant checks delayed entry.
func (lane *metricReadyLane) wrap(pull MetricPull, gap time.Duration) MetricPull {
	return func(ctx context.Context, dst []byte) (MetricPeer, int, func(context.Context) error, error) {
		lane.mu.Lock()
		lane.next = time.Now().Add(gap)
		lane.mu.Unlock()
		return pull(ctx, dst)
	}
}

// Revoke admission before cancellation. Only the synchronous run drains F1.
func (s *metricReadiness) stop() {
	if s == nil || s.self != s {
		return
	}
	s.mu.Lock()
	s.stopped = true
	cancel := s.cancel
	s.cancel = nil
	s.done = nil
	s.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// The authenticated D1 owner binds ctx to session loss and calls stop on
// withdrawal. It must retain this instance until run returns.
func (s *metricReadiness) run(ctx context.Context, p metricProvision, sink metricSink) error {
	if s == nil || s.self != s {
		return c.Invalid
	}
	s.mu.Lock()
	if s.used || s.stopped {
		s.mu.Unlock()
		return c.Unavailable
	}
	s.used = true
	s.mu.Unlock()
	defer s.stop()

	if ctx == nil || sink == nil || p.observe != nil || p.gap <= 0 {
		return c.Invalid
	}
	names := externalNames()
	if len(p.ports) != len(names) {
		return c.Denied
	}
	ports := make(map[string]metricPort, len(names))
	ready := make(map[string]<-chan struct{}, len(names))
	for i, name := range names {
		port, ok := p.ports[name]
		if !ok || port.pull == nil {
			return c.Denied
		}
		lane := &s.lanes[i]
		port.pull = lane.wrap(port.pull, p.gap)
		ports[name] = port
		ready[name] = lane.ch
	}
	p.ports = ports

	session, cancel := context.WithCancel(ctx)
	defer cancel()
	done := session.Done()
	s.mu.Lock()
	if s.stopped {
		s.mu.Unlock()
		return c.Unavailable
	}
	s.cancel = cancel
	s.done = done
	s.mu.Unlock()

	return runObservedMetrics(session, &s.life, p, ready, sink)
}
