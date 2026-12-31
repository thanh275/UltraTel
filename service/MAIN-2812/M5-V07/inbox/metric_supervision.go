// N: metric_supervision.go
package inbox

import (
	"context"
	"sync"
	"time"

	c "ultratel.local/chat/internal/chatcore"
	r "ultratel.local/chat/m5runtime"
)

// Supplied independently by the private D1 supervisor. Authorization must
// check the live owner grant, honor cancellation and never wait for shutdown.
type metricGrant func(context.Context) error

type metricPort struct {
	pin  r.MetricPin
	pull MetricPull
}

type metricProvision struct {
	owner     r.Channel
	metadata  r.Metadata
	zone      *time.Location
	ports     map[string]metricPort
	gap       time.Duration
	budget    time.Duration
	cadence   Cadence
	authorize metricGrant
	observe   Observer
}

// Only the private supervisor owns this instance. The lifetime context
// carries cancellation and deadlines, not owner credentials.
type metricSupervision struct {
	mu      sync.Mutex
	wg      sync.WaitGroup
	stopped bool
	running bool
	active  map[string]bool

	life      context.Context
	cancel    context.CancelFunc
	meter     *Meter
	feed      *Feed
	ingress   MetricIngress
	cadence   Cadence
	budget    time.Duration
	authorize metricGrant
	observe   Observer
}

// Do not propagate caller values to a transport or its acknowledgement.
type metricPeerContext struct{ context.Context }

func (metricPeerContext) Value(any) any { return nil }

func newMetricSupervision(ctx context.Context, p metricProvision) (*metricSupervision, error) {
	if ctx == nil || p.authorize == nil || p.observe == nil ||
		p.gap <= 0 || p.budget <= 0 ||
		p.cadence.Delay < time.Second || p.cadence.Budget < time.Second {
		return nil, c.Invalid
	}
	s := p.owner.Service
	if ctx.Err() != nil || s.DB == nil || p.metadata.DB != s.DB ||
		p.metadata.Environment != s.Environment || p.zone == nil ||
		p.zone == time.Local || p.metadata.Location != p.zone {
		return nil, c.Denied
	}

	names := externalNames()
	if len(p.ports) != len(names) {
		return nil, c.Denied
	}
	pins := make([]r.MetricPin, 0, len(names))
	for _, name := range names {
		port, ok := p.ports[name]
		if !ok || port.pull == nil || port.pin.Name != name ||
			port.pin.Environment != s.Environment || !port.pin.Valid() {
			return nil, c.Denied
		}
		pins = append(pins, port.pin)
	}

	life, cancel := context.WithCancel(ctx)
	d := &metricSupervision{
		life:      life,
		cancel:    cancel,
		active:    make(map[string]bool, len(names)),
		cadence:   p.cadence,
		budget:    p.budget,
		authorize: p.authorize,
		observe:   p.observe,
	}
	ready := false
	defer func() {
		if !ready {
			cancel()
		}
	}()

	setup, finish := context.WithTimeout(life, p.budget)
	defer finish()
	if err := d.check(setup); err != nil {
		return nil, err
	}
	meter, err := NewMeter(setup, p.owner, p.zone, pins)
	if err != nil {
		return nil, err
	}
	feed, err := meter.NewFeed()
	if err != nil {
		return nil, err
	}
	ports := make(map[string]MetricPull, len(names))
	for _, name := range names {
		ports[name] = d.guardPull(p.ports[name].pull)
	}
	ingress, err := NewMetricIngress(feed, ports, p.gap, p.budget)
	if err != nil {
		return nil, err
	}
	d.meter, d.feed, d.ingress = meter, feed, ingress
	if err := d.check(setup); err != nil {
		ingress.Stop()
		return nil, err
	}
	ready = true
	return d, nil
}

// A failed grant revokes the entire instance. A local operation timeout
// alone does not establish that the owner grant has been revoked.
func (d *metricSupervision) check(ctx context.Context) error {
	if d.life.Err() != nil || ctx.Err() != nil {
		return c.Unavailable
	}
	if err := d.authorize(ctx); err != nil {
		d.stop()
		return c.Denied
	}
	if d.life.Err() != nil || ctx.Err() != nil {
		return c.Unavailable
	}
	return nil
}

func (d *metricSupervision) guardPull(pull MetricPull) MetricPull {
	return func(ctx context.Context, dst []byte) (MetricPeer, int, func(context.Context) error, error) {
		if err := d.check(ctx); err != nil {
			return MetricPeer{}, 0, nil, err
		}
		peer, n, ack, err := pull(metricPeerContext{ctx}, dst)
		if err != nil || ack == nil {
			return MetricPeer{}, 0, nil, c.Unavailable
		}
		if err := d.check(ctx); err != nil {
			return MetricPeer{}, 0, nil, err
		}
		return peer, n, func(one context.Context) error {
			if err := d.check(one); err != nil {
				return err
			}
			if err := ack(metricPeerContext{one}); err != nil {
				return err
			}
			return d.check(one)
		}, nil
	}
}

// Admission and WaitGroup.Add are serialized with shutdown. No callback,
// authorization check, cancellation or blocking wait runs under mu.
func (d *metricSupervision) enter(name string, run bool) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.stopped || d.life.Err() != nil {
		return c.Unavailable
	}
	if run {
		if d.running {
			return c.Unavailable
		}
		d.running = true
	} else {
		if _, ok := d.feed.pins[name]; !ok {
			return c.Denied
		}
		if d.active[name] {
			return c.Unavailable
		}
		d.active[name] = true
	}
	d.wg.Add(1)
	return nil
}

func (d *metricSupervision) leave(name string, run bool) {
	d.mu.Lock()
	if run {
		d.running = false
	} else {
		delete(d.active, name)
	}
	d.mu.Unlock()
	d.wg.Done()
}

// D1 chooses the slot. A successful return acknowledges local buffering
// only; persistence is reported separately through Observation.Metrics.
func (d *metricSupervision) receive(name string) error {
	if d == nil || len(name) == 0 || len(name) > 96 {
		return c.Invalid
	}
	if err := d.enter(name, false); err != nil {
		return err
	}
	defer d.leave(name, false)

	one, cancel := context.WithTimeout(d.life, d.budget)
	defer cancel()
	if err := d.check(one); err != nil {
		return err
	}
	if err := d.ingress.Receive(one, name); err != nil {
		return err
	}
	return d.check(one)
}

// RunMetrics calls Ingest even after a failed fetch. Check the live grant
// independently of fetch expiry, including when no packets can be read.
type supervisedMetricSource struct{ d *metricSupervision }

func (s supervisedMetricSource) ReadSamples(ctx context.Context) (map[string][]byte, error) {
	d := s.d
	if ctx == nil || d.life == nil {
		d.stop()
		return nil, c.Unavailable
	}
	deadline, ok := ctx.Deadline()
	if !ok {
		d.stop()
		return nil, c.Unavailable
	}

	// Bound both checks by the remaining pass, never a fresh timeout.
	grant, cancel := context.WithDeadline(d.life, deadline.Add(d.cadence.Budget/2))
	defer cancel()
	limit, _ := grant.Deadline()
	check := func() error {
		if err := d.check(grant); err != nil {
			return err
		}
		if !time.Now().Before(limit) {
			return c.Unavailable
		}
		return nil
	}
	if err := check(); err != nil {
		d.stop()
		return nil, err
	}

	var packets map[string][]byte
	var err error = c.Unavailable
	if ctx.Err() == nil && time.Now().Before(deadline) {
		packets, err = d.feed.ReadSamples(ctx)
	}
	if grantErr := check(); grantErr != nil {
		d.stop()
		return nil, grantErr
	}
	if err != nil {
		return nil, err
	}
	if ctx.Err() != nil || !time.Now().Before(deadline) {
		return nil, c.Unavailable
	}
	return packets, nil
}

func (d *metricSupervision) report(ctx context.Context, out Observation) error {
	if err := d.check(ctx); err != nil {
		return err
	}
	if err := d.observe(ctx, out); err != nil {
		return err
	}
	return d.check(ctx)
}

// The supervisor calls this synchronously in its own execution lane.
// Meter.NewFeed supplied the immutable pin snapshot for this instance.
func (d *metricSupervision) runMetrics() error {
	if d == nil {
		return c.Invalid
	}
	if err := d.enter("", true); err != nil {
		return err
	}
	defer d.leave("", true)

	one, cancel := context.WithTimeout(d.life, d.cadence.Budget)
	err := d.check(one)
	cancel()
	if err != nil {
		return err
	}
	return d.meter.RunMetrics(d.life, d.cadence, supervisedMetricSource{d}, d.report)
}

// Revocation is nonblocking and safe from synchronous callbacks.
// The owner supervisor also calls stop immediately on grant withdrawal.
func (d *metricSupervision) stop() {
	if d == nil {
		return
	}
	d.mu.Lock()
	d.stopped = true
	d.mu.Unlock()
	d.cancel()
}

// Only the external supervisor may wait, never an admitted call or callback.
// Drain before invoking the ingress's blocking Stop.
func (d *metricSupervision) wait() {
	if d == nil {
		return
	}
	d.stop()
	d.wg.Wait()
	d.ingress.Stop()
}
