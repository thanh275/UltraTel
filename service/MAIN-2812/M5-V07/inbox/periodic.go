// Private orchestration. No init(), sockets, credentials, process startup,
// storage configuration or background goroutines. A provisioned supervisor
// runs each loop independently in the corresponding privilege domain.
package inbox

import (
	"context"
	"time"
	c "ultratel.local/chat/internal/chatcore"
	d "ultratel.local/chat/m5delivery"
	r "ultratel.local/chat/m5runtime"
)

// Independent per-loop settings, provided by the local operator, never HTTP.
type Cadence struct{ Delay, Budget time.Duration }
type Counts struct{ Selected, Delivered, Failed, Pending int }

// Incomplete reports a loop error, not the state of a backup or a service.
// Never publish this private aggregate as a signed metric or terminal proof.
type Observation struct {
	Lane       string
	Incomplete bool
	Events     Counts
	Backup     r.BackupResult
	Metrics    MeterResult
}
type Observer func(context.Context, Observation) error

// Run immediately, then wait after each completed pass. The DB, peers and
// reporting sink must honor cancellation. Fail closed on a broken observer;
// transient delivery failures are visible and retried on the next sweep.
func periodic(ctx context.Context, cad Cadence, observe Observer, step func(context.Context) (Observation, error)) error {
	if observe == nil || step == nil || cad.Delay < time.Second || cad.Budget < time.Second {
		return c.Invalid
	}
	for ctx.Err() == nil {
		pass, cancel := context.WithTimeout(ctx, cad.Budget)
		out, err := step(pass)
		out.Incomplete = err != nil || pass.Err() != nil
		cancel()
		if ctx.Err() != nil {
			return ctx.Err()
		}
		note, stop := context.WithTimeout(ctx, cad.Budget)
		err = observe(note, out)
		timedOut := note.Err() != nil
		stop()
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil || timedOut {
			return c.Unavailable
		}
		timer := time.NewTimer(cad.Delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
	return ctx.Err()
}

func (p *Pump) RunPolicies(ctx context.Context, cad Cadence, limit int, peer PolicyReceiver, observe Observer) error {
	if p == nil || peer == nil || limit < 1 || limit > 64 || !p.catalog.WorkerValid(p.relay.Pins.Environment) {
		return c.Invalid
	}
	var page policyPage
	return periodic(ctx, cad, observe, func(one context.Context) (Observation, error) {
		next, counts, err := p.policyBatch(one, peer, page, limit)
		page = next
		return Observation{Lane: "policy", Events: counts}, err
	})
}

func (p *Pump) RunRestrictions(ctx context.Context, cad Cadence, limit int, observe Observer) error {
	if p == nil || limit < 1 || limit > 64 || !p.catalog.WorkerValid(p.relay.Pins.Environment) {
		return c.Invalid
	}
	var page d.Page
	return periodic(ctx, cad, observe, func(one context.Context) (Observation, error) {
		// DrainRestrictions returns the end of its selection even on cancellation.
		// Read one head at a time so a slow peer cannot skip unvisited keys.
		out := Observation{Lane: "restriction"}
		var fault error
		for i := 0; i < limit; i++ {
			if one.Err() != nil {
				return out, one.Err()
			}
			b, err := p.Restrictions(one, page, 1)
			if b.Selected == 0 {
				if err != nil {
					return out, err
				}
				page = d.Page{}
				break
			}
			page = b.Next
			out.Events.Selected += b.Selected
			out.Events.Delivered += b.Delivered
			out.Events.Failed += b.Failed
			out.Events.Pending += b.Pending
			if err != nil {
				fault = err
			}
			if !page.More() {
				break
			}
		}
		return out, fault
	})
}

// Only reconcile terminal device receipts. No captured ticket, Wake, replay
// of notification content or implicit confirmation of a staged inbox row.
func (p *Pump) RunRecovery(ctx context.Context, cad Cadence, limit int, observe Observer) error {
	if p == nil || limit < 1 || limit > 64 || !p.catalog.WorkerValid(p.relay.Pins.Environment) {
		return c.Invalid
	}
	var page FinalPage
	return periodic(ctx, cad, observe, func(one context.Context) (Observation, error) {
		b, err := p.Recover(one, page, limit)
		if err == nil || b.Selected > 0 {
			page = b.Next
		}
		return Observation{Lane: "notice-final", Events: Counts{b.Selected, b.Delivered, b.Failed, b.Pending}}, err
	})
}

// The actual private transport owns admission limits and transfers bounded
// packets to this loop. Never infer readings from an absent peer or timeout.
type SampleSource interface {
	ReadSamples(context.Context) (map[string][]byte, error)
}

func (m *Meter) RunMetrics(ctx context.Context, cad Cadence, source SampleSource, observe Observer) error {
	if m == nil || m.store.DB == nil || source == nil {
		return c.Invalid
	}
	return periodic(ctx, cad, observe, func(one context.Context) (Observation, error) {
		// Budget at most half for fetching to leave time for reading local metadata
		// and persisting valid samples; a failed external fetch supplies no bytes.
		fetch, stop := context.WithTimeout(one, cad.Budget/2)
		samples, err := source.ReadSamples(fetch)
		failed := err != nil || fetch.Err() != nil
		stop()
		accepted := make(map[string][]byte)
		if !failed && len(samples) <= len(externalNames()) {
			for _, name := range externalNames() {
				if packet, ok := samples[name]; ok && len(packet) > 0 && len(packet) <= 4096 {
					accepted[name] = packet
				}
			}
			if len(accepted) != len(samples) {
				failed = true
			}
		} else {
			failed = true
		}
		result, saveErr := m.Ingest(one, accepted)
		if failed {
			saveErr = c.Unavailable
		}
		return Observation{Lane: "metrics", Metrics: result}, saveErr
	})
}

func RunBackups(ctx context.Context, cad Cadence, lane *r.BackupLane, mac r.BackupPeer, observe Observer) error {
	if lane == nil || mac == nil {
		return c.Invalid
	}
	return periodic(ctx, cad, observe, func(one context.Context) (Observation, error) {
		result, err := lane.Cycle(one, mac)
		return Observation{Lane: "backup", Backup: result}, err
	})
}
