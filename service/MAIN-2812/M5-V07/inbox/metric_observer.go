// N: metric_observer.go
package inbox

import (
	"context"
	"time"

	c "ultratel.local/chat/internal/chatcore"
)

type metricSlotState uint8

const (
	metricUnreported metricSlotState = iota
	metricRecorded
	metricUnavailable
)

// Private persistence summary, not a reading, receipt or completion proof.
// External slots follow externalNames(); DB commits are a count only.
type metricDigest struct {
	incomplete     bool
	localCommitted int
	external       [17]metricSlotState
}

type metricSink func(context.Context, metricDigest) error

// Expose cancellation and deadline without embedding the original context.
type metricReportContext struct {
	parent context.Context
}

func (v metricReportContext) Deadline() (time.Time, bool) { return v.parent.Deadline() }
func (v metricReportContext) Done() <-chan struct{}       { return v.parent.Done() }
func (v metricReportContext) Err() error                  { return v.parent.Err() }
func (metricReportContext) Value(any) any                 { return nil }

func digestMetrics(out Observation) (metricDigest, error) {
	var d metricDigest
	m := out.Metrics
	names := externalNames()
	nr, nu := len(m.Recorded), len(m.Unavailable)

	if out.Lane != "metrics" || m.LocalCommitted < 0 || m.LocalCommitted > 3 ||
		nr > len(names) || nu > len(names) {
		return metricDigest{}, c.Invalid
	}
	d.incomplete = out.Incomplete
	d.localCommitted = m.LocalCommitted

	// Ingest can return before collecting or attempting any slot.
	if nr == 0 && nu == 0 {
		if !out.Incomplete || m.LocalCommitted != 0 {
			return metricDigest{}, c.Invalid
		}
		return d, nil
	}
	if nr+nu != len(names) ||
		(!out.Incomplete && (m.LocalCommitted != 3 || nr != len(names))) {
		return metricDigest{}, c.Invalid
	}

	// Ingest appends each canonical name to exactly one ordered list.
	// Consume both lists in lockstep with the canonical slot order.
	ri, ui := 0, 0
	for i, name := range names {
		if (ri < nr && len(m.Recorded[ri]) > 96) ||
			(ui < nu && len(m.Unavailable[ui]) > 96) {
			return metricDigest{}, c.Invalid
		}
		recorded := ri < nr && m.Recorded[ri] == name
		unavailable := ui < nu && m.Unavailable[ui] == name
		if recorded == unavailable {
			return metricDigest{}, c.Invalid
		}
		if recorded {
			d.external[i] = metricRecorded
			ri++
		} else {
			d.external[i] = metricUnavailable
			ui++
		}
	}
	if ri != nr || ui != nu {
		return metricDigest{}, c.Invalid
	}
	return d, nil
}

// The sink is synchronous and must honor the supplied cancellation signal.
func metricObserver(sink metricSink) Observer {
	return func(ctx context.Context, out Observation) error {
		if ctx == nil || sink == nil {
			return c.Invalid
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		d, err := digestMetrics(out)
		if err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}

		err = sink(metricReportContext{parent: ctx}, d)
		expired := ctx.Err()
		// Only exact cancellation from this context is pure interruption.
		// Never discard an independent, wrapped or joined sink failure.
		if err != nil && err != expired {
			return metricLifetimeError(err)
		}
		return expired
	}
}

// The private D1 owner supplies the existing single-use lifetime.
// Attach only to the local provision copy; never replace an observer.
func runObservedMetrics(ctx context.Context, life *metricLifetime, p metricProvision,
	ready map[string]<-chan struct{}, sink metricSink) error {
	if ctx == nil || life == nil || sink == nil || p.observe != nil {
		return c.Invalid
	}
	p.observe = metricObserver(sink)
	return life.run(ctx, p, ready)
}
