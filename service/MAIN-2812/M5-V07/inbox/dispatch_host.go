package inbox

import (
	"context"
	"database/sql"
	"sync"
	"time"

	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
	r "ultratel.local/chat/m5runtime"
)

// DispatchHost is for a private supervisor with independently provisioned
// reader and settlement pools. The supervisor must cancel ctx immediately on
// grant loss and retain both pools until Run returns. All callbacks must be
// concurrency-safe, honor cancellation and enforce the live grant at effect
// time. Signals represent fresh authenticated A3 events only. Take must
// atomically consume one such event and obtain its current ticket, never a
// cached ticket or client claim. Observe and ReportWake receive only private
// aggregates and delivery status. Never expose raw events or secrets.
type DispatchHost struct {
	Reader, Settlement                                   *sql.DB
	Catalog                                              *r.CatalogTrust
	Pins                                                 r.ReceiptPins
	Notices                                              NoticeReceiver
	Controls                                             ControlReceiver
	Peer                                                 PolicyReceiver
	Take                                                 func(context.Context) (string, devices.Ticket, error)
	PolicyCadence, RestrictionCadence, RecoveryCadence    Cadence
	PolicyLimit, RestrictionLimit, RecoveryLimit          int
	Observe                                              Observer
	WakeBudget                                           time.Duration
	Signals                                              <-chan struct{}
	ReportWake                                           func(context.Context, bool) error
}

// Run blocks for one grant lifetime. A stopped lane ends the entire host.
func (h DispatchHost) Run(ctx context.Context) error {
	if ctx == nil || ctx.Done() == nil {
		return c.Invalid
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	valid := func(cad Cadence, limit int) bool {
		return limit >= 1 && limit <= 64 && cad.Delay >= time.Second && cad.Delay <= 24*time.Hour &&
			cad.Budget >= time.Second && cad.Budget <= 24*time.Hour
	}
	if h.Reader == nil || h.Settlement == nil || h.Reader == h.Settlement ||
		h.Catalog == nil || h.Pins.Environment == "" || missingReceiver(h.Notices) ||
		missingReceiver(h.Controls) || missingReceiver(h.Peer) || h.Take == nil ||
		h.Observe == nil || h.Signals == nil || h.ReportWake == nil ||
		h.WakeBudget <= 0 || h.WakeBudget > 24*time.Hour ||
		!valid(h.PolicyCadence, h.PolicyLimit) || !valid(h.RestrictionCadence, h.RestrictionLimit) ||
		!valid(h.RecoveryCadence, h.RecoveryLimit) {
		return c.Invalid
	}
	unavailable := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		return c.Unavailable
	}
	live := func(one context.Context) bool {
		end, timed := one.Deadline()
		return one.Err() == nil && h.Catalog.WorkerValid(h.Pins.Environment) &&
			one.Err() == nil && (!timed || time.Now().Before(end))
	}
	if !live(ctx) {
		return unavailable()
	}
	setup, finish := context.WithTimeout(ctx, h.WakeBudget)
	d, err := BindDispatch(setup, h.Reader, h.Settlement, h.Catalog, h.Pins,
		h.Notices, h.Controls, h.Peer, h.Take, h.WakeBudget)
	ready := err == nil && d != nil && live(setup)
	finish()
	if !ready {
		if d != nil {
			d.Stop()
		}
		return unavailable()
	}

	work, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	lane := func(run func(context.Context, Cadence, int, Observer) error, cad Cadence, limit int) {
		defer wg.Done()
		defer cancel()
		run(work, cad, limit, h.Observe)
	}
	wg.Add(4)
	go lane(d.Policies, h.PolicyCadence, h.PolicyLimit)
	go lane(d.Restrictions, h.RestrictionCadence, h.RestrictionLimit)
	go lane(d.Recovery, h.RecoveryCadence, h.RecoveryLimit)
	go func() {
		defer wg.Done()
		defer cancel()
		for {
			select {
			case <-work.Done():
				return
			case _, ok := <-h.Signals:
				if !ok || !live(work) {
					return
				}
				out, err := d.Wake(work)
				if err != nil || (out != "" && out != "failed" && out != "delivered") || !live(work) {
					return
				}
				note, stop := context.WithTimeout(work, h.WakeBudget)
				reported := live(note) && h.ReportWake(note, out == "delivered") == nil && live(note)
				stop()
				if !reported {
					return
				}
			}
		}
	}()
	<-work.Done()
	cancel()
	d.Stop()
	wg.Wait()
	return unavailable()
}
