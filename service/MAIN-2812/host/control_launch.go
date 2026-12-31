package host

import (
	"bytes"
	"context"
	"crypto/ed25519"

	"ultratel.local/chat/internal/admin"
	"ultratel.local/chat/internal/devices"
	inbox "ultratel.local/chat/m5inbox"
	r "ultratel.local/chat/m5runtime"
)

// ControlDeployment runs one private role under a signed supervisor. The
// source must synchronously cancel ctx on grant loss and retain the separate
// pools until Run returns. Every receiver and provider must independently
// enforce current authority at each effect and honor cancellation.
type ControlDeployment struct {
	Environment string
	Dispatch    *inbox.DispatchHost
	Backup      *inbox.BackupHost
}

func (d ControlDeployment) run(ctx context.Context, env string, live func() bool) error {
	if !chatContextLive(ctx) || live == nil || !originEnvironment.MatchString(env) ||
		d.Environment != env || (d.Dispatch == nil) == (d.Backup == nil) {
		return errLaunch
	}
	var dispatch inbox.DispatchHost
	var backup inbox.BackupHost
	var catalog *r.CatalogTrust
	var pins r.ReceiptPins
	var observe inbox.Observer
	if d.Dispatch != nil {
		dispatch = *d.Dispatch
		if dispatch.Reader == nil || dispatch.Settlement == nil || dispatch.Reader == dispatch.Settlement ||
			dispatch.Take == nil || dispatch.ReportWake == nil {
			return errLaunch
		}
		catalog, pins, observe = dispatch.Catalog, dispatch.Pins, dispatch.Observe
	} else {
		backup = *d.Backup
		if backup.Environment != env || backup.Store == nil || backup.Store == backup.Policy ||
			backup.Store == backup.Owner || backup.Store == backup.Registration ||
			backup.Check == nil || backup.Poll == nil {
			return errLaunch
		}
		catalog, pins, observe = backup.Catalog, backup.Pins, backup.Observe
	}
	if catalog == nil || observe == nil || pins.Environment != env {
		return errLaunch
	}
	for _, key := range []*ed25519.PublicKey{&pins.Control, &pins.Notice, &pins.Mac} {
		if len(*key) != ed25519.PublicKeySize {
			return errLaunch
		}
		*key = bytes.Clone(*key)
		if bytes.Equal(*key, make([]byte, ed25519.PublicKeySize)) {
			return errLaunch
		}
	}
	if bytes.Equal(pins.Control, pins.Notice) || bytes.Equal(pins.Control, pins.Mac) ||
		bytes.Equal(pins.Notice, pins.Mac) {
		return errLaunch
	}
	current := func(call context.Context) bool {
		return chatContextLive(ctx) && chatContextLive(call) && live() &&
			catalog.WorkerValid(env) && chatContextLive(ctx) && chatContextLive(call)
	}
	guardedObserve := func(call context.Context, out inbox.Observation) error {
		if !current(call) {
			return errLaunch
		}
		err := observe(call, out)
		if !current(call) || err != nil {
			return errLaunch
		}
		return nil
	}
	var run func(context.Context) error
	if d.Dispatch != nil {
		dispatch.Pins, dispatch.Observe = pins, guardedObserve
		take, report := dispatch.Take, dispatch.ReportWake
		// Run binds the original receivers and supplies the bounded wake contexts.
		dispatch.Take = func(call context.Context) (string, devices.Ticket, error) {
			if !current(call) {
				return "", devices.Ticket{}, errLaunch
			}
			zone, ticket, err := take(call)
			if !current(call) || err != nil || zone != env {
				return "", devices.Ticket{}, errLaunch
			}
			return zone, ticket, nil
		}
		dispatch.ReportWake = func(call context.Context, delivered bool) error {
			if !current(call) {
				return errLaunch
			}
			err := report(call, delivered)
			if !current(call) || err != nil {
				return errLaunch
			}
			return nil
		}
		run = dispatch.Run
	} else {
		backup.Pins, backup.Observe = pins, guardedObserve
		check, poll := backup.Check, backup.Poll
		backup.Check = func(call context.Context, session string) error {
			if session != env || !current(call) {
				return errLaunch
			}
			err := check(call, session)
			if !current(call) || err != nil {
				return errLaunch
			}
			return nil
		}
		// BackupHost owns scheduling and checks the session around each poll.
		backup.Poll = func(call context.Context, event admin.Event, schedule admin.Schedule) (*r.MacProof, error) {
			if event.Environment != env || !current(call) {
				return nil, errLaunch
			}
			proof, err := poll(call, event, schedule)
			if !current(call) || err != nil {
				return nil, errLaunch
			}
			return proof, nil
		}
		run = backup.Run
	}
	if !current(ctx) {
		return errLaunch
	}
	err := run(ctx)
	if !current(ctx) || err != nil {
		return errLaunch
	}
	return nil
}
