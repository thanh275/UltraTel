// Package rt counts calls on the authoritative call coordinator, not on the
// D1 host. A per-SFU list cannot account for direct calls. No participant data
// is returned by this package. The input must include all live candidates.
package rt

import (
	"context"
	"time"
	"ultratel.local/chat/internal/calls"
	"ultratel.local/chat/internal/metricwire"
	"ultratel.local/chat/m5measure"
)

// A single pass in call-ID order. Do not mutate live call state: Sweep
// advances revisions and removes stale seats from the working copy only.
type counter struct{ last string }

func (c *counter) count(at time.Time, x calls.Call) (int64, error) {
	if x.ID <= c.last || x.Room == "" || x.Revision == 0 || x.Created.IsZero() || x.Created.After(at) || !x.Started.IsZero() && (x.Started.Before(x.Created) || x.Started.After(at)) {
		return 0, measure.Unavailable
	}
	c.last = x.ID
	if !x.Live() {
		if x.Result == "" || x.Ended.IsZero() || x.Ended.Before(x.Created) || x.Ended.After(at) || x.Ended.Before(x.Started) {
			return 0, measure.Unavailable
		}
		return 0, nil
	}
	if len(x.Legs) == 0 {
		return 0, measure.Unavailable
	}
	for _, leg := range x.Legs {
		if leg.Lease.IsZero() {
			return 0, measure.Unavailable
		}
	}
	for _, inv := range x.Invites {
		if inv.Until.IsZero() {
			return 0, measure.Unavailable
		}
	}
	current := x.Copy()
	if current.Sweep(at) != nil {
		return 0, measure.Unavailable
	}
	if current.Started.IsZero() || !current.Live() {
		return 0, nil
	}
	return 1, nil
}

// A started, not-yet-ended call contributes one, even during its bounded
// reconnect interval. Counting legs, ringing attempts or devices is incorrect.
func Publish(ctx context.Context, pin metricwire.Pin, limit int64, open measure.Open[calls.Call], sign metricwire.Sign, submit measure.Submit) error {
	if pin.Name != "activeCalls" || open == nil {
		return measure.Unavailable
	}
	read := func(ctx context.Context) (metricwire.Observation, error) {
		var c counter
		return measure.Sum(ctx, pin, limit, open, c.count)
	}
	return measure.Send(ctx, pin, read, sign, submit)
}
