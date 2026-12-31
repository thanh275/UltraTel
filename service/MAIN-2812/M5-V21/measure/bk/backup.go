// Package bk reports Mac readiness and lateness, never a completion event.
// No vault handles, job IDs or manifests are included in a metric packet.
package bk

import (
	"context"
	"time"
	"ultratel.local/chat/internal/metricwire"
	"ultratel.local/chat/m5measure"
	"ultratel.local/chat/snapshot"
	"ultratel.local/mac/mac"
)

// One private, consistent observation. Absent means verified absence at the
// source, never inability to read it. Confirm checks the latest local receipt
// against the independently accepted completion for the same environment.
type State struct {
	Window               measure.Window
	Available            mac.Availability
	EveryHours, KeepDays int
	Absent               bool
	Last                 snapshot.Receipt
}
type Read func(context.Context) (State, error)
type Confirm func(context.Context, string, snapshot.Receipt) error

func (s State) observe(ctx context.Context, pin metricwire.Pin, confirm Confirm) (metricwire.Observation, error) {
	var none metricwire.Observation
	w, a, r := s.Window, s.Available, s.Last
	if ctx.Err() != nil || !w.Valid(pin) || w.Expected != 1 || !w.At.Equal(a.Now) || a.Free < 0 || s.EveryHours < 1 || s.EveryHours > 8760 || s.KeepDays < 1 || s.KeepDays > 36500 {
		return none, measure.Unavailable
	}
	if s.Absent {
		if r != (snapshot.Receipt{}) || !a.Last.IsZero() {
			return none, measure.Unavailable
		}
	} else {
		if r.Environment != pin.Environment || r.Snapshot == "" || r.Items < 3 || r.Bytes < int64(r.Items) || r.At.IsZero() || r.At.After(w.At) || r.At.Nanosecond()%1000 != 0 || !r.At.Equal(a.Last) {
			return none, measure.Unavailable
		}
		if confirm == nil || confirm(ctx, pin.Environment, r) != nil || ctx.Err() != nil {
			return none, measure.Unavailable
		}
	}
	policy := mac.Policy{Zone: pin.Environment, Every: time.Duration(s.EveryHours) * time.Hour, Retention: time.Duration(s.KeepDays) * 24 * time.Hour}
	state := mac.Report(policy, a)
	status := "warning"
	if !s.Absent && state.Ready && !state.Late {
		status = "ok"
	}
	return metricwire.Observation{Measured: w.At, Status: status}, nil
}

func Publish(ctx context.Context, pin metricwire.Pin, read Read, confirm Confirm, sign metricwire.Sign, submit measure.Submit) error {
	if pin.Name != "backup" || read == nil || confirm == nil {
		return measure.Unavailable
	}
	sample := func(ctx context.Context) (metricwire.Observation, error) {
		state, err := read(ctx)
		if err != nil {
			return metricwire.Observation{}, measure.Unavailable
		}
		return state.observe(ctx, pin, confirm)
	}
	return measure.Send(ctx, pin, sample, sign, submit)
}
