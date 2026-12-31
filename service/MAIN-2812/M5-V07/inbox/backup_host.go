package inbox

import (
	"context"
	"database/sql"
	"time"
	"ultratel.local/chat/internal/admin"
	c "ultratel.local/chat/internal/chatcore"
	r "ultratel.local/chat/m5runtime"
)

// BackupHost uses a separately provisioned backup worker pool. Policy, Owner
// and Registration are exclusion checks only. The supervisor must cancel the
// authenticated link on disconnect, re-pair or revocation. Poll must durably
// deduplicate by environment and job ID and retain the original completion.
// It may signal or read a job, never transfer or acknowledge one.
type BackupHost struct {
	Store, Policy, Owner, Registration *sql.DB
	Catalog                            *r.CatalogTrust
	Pins                               r.ReceiptPins
	Environment                        string
	Poll                               func(context.Context, admin.Event, admin.Schedule) (*r.MacProof, error)
	Check                              func(context.Context, string) error
	Observe                            Observer
	Cadence                            Cadence
}

func (h *BackupHost) Run(link context.Context) error {
	if h == nil || link == nil || link.Done() == nil {
		return c.Invalid
	}
	if err := link.Err(); err != nil {
		return err
	}
	if h.Store == nil || h.Store == h.Policy || h.Store == h.Owner || h.Store == h.Registration ||
		h.Catalog == nil || h.Environment == "" || h.Environment != h.Pins.Environment ||
		h.Poll == nil || h.Check == nil || h.Observe == nil ||
		h.Cadence.Delay < time.Second || h.Cadence.Budget < time.Second {
		return c.Invalid
	}
	env, check, poll := h.Environment, h.Check, h.Poll
	authorized := func(ctx context.Context) bool {
		return link.Err() == nil && ctx.Err() == nil && check(ctx, env) == nil &&
			ctx.Err() == nil && link.Err() == nil
	}
	unavailable := func() error {
		if err := link.Err(); err != nil {
			return err
		}
		return c.Unavailable
	}
	setup, cancel := context.WithTimeout(link, h.Cadence.Budget)
	defer cancel()
	if !authorized(setup) {
		return unavailable()
	}
	lane, err := r.NewBackupLane(setup, h.Store, h.Catalog, h.Pins)
	if err != nil || setup.Err() != nil {
		return unavailable()
	}
	peer, err := lane.BindBackup(link, env, func(ctx context.Context, e admin.Event, s admin.Schedule) (*r.MacProof, error) {
		if e.Environment != env || !authorized(ctx) {
			return nil, c.Unavailable
		}
		proof, err := poll(ctx, e, s)
		if !authorized(ctx) || err != nil {
			return nil, c.Unavailable
		}
		return proof, nil
	})
	if err != nil || setup.Err() != nil {
		return unavailable()
	}
	cancel()
	return RunBackups(link, h.Cadence, lane, peer, h.Observe)
}
