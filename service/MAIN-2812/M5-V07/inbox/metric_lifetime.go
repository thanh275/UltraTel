// N: metric_lifetime.go
package inbox

import (
	"context"
	"errors"
	"sync"

	c "ultratel.local/chat/internal/chatcore"
)

// D1 owns one non-copyable lifetime per provisioned session.
type metricLifetime struct {
	mu   sync.Mutex
	used bool
}

// A receive failure identifies a pinned slot, not a revoked grant.
type metricReceiveError struct {
	name string
	err  error
}

func (e *metricReceiveError) Error() string { return "metric receive failed: " + e.name }
func (e *metricReceiveError) Unwrap() error { return e.err }

func metricLifetimeError(err error) error {
	switch {
	case errors.Is(err, c.Invalid):
		return c.Invalid
	case errors.Is(err, c.Denied):
		return c.Denied
	default:
		return c.Unavailable
	}
}

// Only this type describes the result of the grant callback. The same
// status on a receive path is NOT evidence of revocation.
type metricGrantError struct{ err error }

func (e *metricGrantError) Error() string { return "metric authorization failed" }
func (e *metricGrantError) Unwrap() error { return e.err }

// Keep the observer boundary distinct from the loop's return status.
// periodic may report unavailability or parent cancellation instead of the
// cause returned by the observer. Never retain raw diagnostic values.
type metricObserverError struct{ err error }

func (e *metricObserverError) Error() string { return "metric observer failed" }
func (e *metricObserverError) Unwrap() error { return e.err }

// The owner supplies cancellation and independent post-gap readiness signals.
// Neither a signal nor an ACK is a grant or a persistence result.
func (l *metricLifetime) run(ctx context.Context, p metricProvision, ready map[string]<-chan struct{}) error {
	if l == nil || ctx == nil {
		return c.Invalid
	}
	l.mu.Lock()
	if l.used {
		l.mu.Unlock()
		return c.Unavailable
	}
	l.used = true
	l.mu.Unlock()

	names := externalNames()
	if len(ready) != len(names) || p.authorize == nil {
		return c.Invalid
	}
	var lanes [17]<-chan struct{}
	seen := make(map[<-chan struct{}]bool, len(names))
	for i, name := range names {
		ch := ready[name]
		if ch == nil || seen[ch] {
			return c.Invalid
		}
		seen[ch] = true
		lanes[i] = ch
	}

	life, cancel := context.WithCancel(ctx)
	defer cancel()

	// Keep independent, bounded evidence at the callback boundary rather
	// than trying to reconstruct it from d.check or periodic. One entry
	// per safe category suffices, including simultaneous failures.
	var mu sync.Mutex
	var grants [3]error
	grantResult := func() error {
		mu.Lock()
		snapshot := grants
		mu.Unlock()
		return errors.Join(snapshot[:]...)
	}
	authorize := p.authorize
	p.authorize = func(one context.Context) error {
		err := authorize(one)
		if err == nil {
			return nil
		}
		// Only pure cancellation/expiry from the very same context.
		// The mandatory post-check sees its irreversible error.
		if expired := one.Err(); expired != nil && err == expired {
			return nil
		}
		denied := errors.Is(err, c.Denied)
		invalid := errors.Is(err, c.Invalid)
		unavailable := errors.Is(err, c.Unavailable) || (!denied && !invalid)
		mu.Lock()
		if denied {
			grants[0] = &metricGrantError{err: c.Denied}
		}
		if invalid {
			grants[1] = &metricGrantError{err: c.Invalid}
		}
		if unavailable {
			grants[2] = &metricGrantError{err: c.Unavailable}
		}
		mu.Unlock()
		cancel()
		if denied {
			return c.Denied
		}
		// d.check maps every non-nil callback result to Denied. Do not
		// manufacture a denial: cancel synchronously, then use its second
		// life/ctx check. This wrapper is private to that call site.
		return nil
	}

	if p.observe == nil {
		return c.Invalid
	}
	// Only the synchronous Meter lane calls observe. The other lanes
	// can cancel this lane, but do not read or mutate observerFailure.
	var observerFailure error
	observe := p.observe
	p.observe = func(note context.Context, out Observation) error {
		limit, timed := note.Deadline()
		parentLimit, bounded := life.Deadline()
		err := observe(note, out)
		noteErr := note.Err()
		parentErr := life.Err()
		// A later parent timeout cannot reclassify a shorter local one.
		// Do not erase an independent (including wrapped or joined) error.
		inherited := timed && bounded && !limit.Before(parentLimit) &&
			parentErr == context.DeadlineExceeded && noteErr == context.DeadlineExceeded
		interrupted := noteErr == context.Canceled && parentErr != nil
		if err != nil && !(err == noteErr && (inherited || interrupted)) {
			observerFailure = &metricObserverError{err: metricLifetimeError(err)}
		} else if noteErr == context.DeadlineExceeded && !inherited {
			observerFailure = &metricObserverError{err: c.Unavailable}
		}
		return err
	}

	d, err := newMetricSupervision(life, p)
	if err != nil {
		if grant := grantResult(); grant != nil {
			return grant
		}
		// A failed pin or metadata check can deny setup without any
		// grant callback. Only the parent lifetime signals cancellation.
		if life.Err() != nil {
			return c.Unavailable
		}
		return metricLifetimeError(err)
	}

	var workers sync.WaitGroup
	var slots [17]error
	for i, name := range names {
		ch := lanes[i]
		workers.Add(1)
		go func(name string, ch <-chan struct{}, slot *error) {
			defer workers.Done()
			for {
				select {
				case <-d.life.Done():
					return
				case _, ok := <-ch:
					if d.life.Err() != nil {
						return
					}
					var e error
					if !ok {
						e = c.Unavailable
					} else {
						e = d.receive(name)
					}
					if e != nil {
						// Record the slot even if d.check has stopped d.life.
						// An interrupted slot is not proof of revocation.
						issue := &metricReceiveError{name: name, err: metricLifetimeError(e)}
						*slot = issue
						cancel()
						return
					}
				}
			}
		}(name, ch, &slots[i])
	}

	// runMetrics performs the live grant check before Meter.RunMetrics.
	err = d.runMetrics()
	var loopFailure error
	if err != nil && err != d.life.Err() {
		loopFailure = metricLifetimeError(err)
	}
	// Stop the lanes before collecting their results, even on a broken
	// observer or a return concurrent with a receive failure.
	d.stop()
	workers.Wait()
	d.wait()

	result := grantResult()
	denied := errors.Is(result, c.Denied)
	if observerFailure != nil {
		result = errors.Join(result, observerFailure)
	}
	// periodic collapses an observer error to Unavailable. Preserve its
	// cause once; do not count that projection as an independent fault.
	if loopFailure != nil && !(denied && loopFailure == c.Denied) &&
		!(observerFailure != nil && loopFailure == c.Unavailable) {
		result = errors.Join(result, loopFailure)
	}
	for _, err := range slots {
		if err != nil {
			result = errors.Join(result, err)
		}
	}
	if result == nil {
		return c.Unavailable
	}
	return result
}
