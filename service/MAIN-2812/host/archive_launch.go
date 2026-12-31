package host

import (
	"context"

	s "ultratel.local/chat/snapshot"
	mac "ultratel.local/mac/mac"
)

// ArchiveDeployment requests one supervisor-provisioned archive operation.
type ArchiveDeployment struct {
	Environment string
	Job         ArchiveJob
	Policy      mac.Policy
	Backup      *ArchiveBackup
	Restore     *ArchiveRestore
}

type ArchiveBackup struct {
	Manual bool
	Record func(context.Context, mac.Status, int) error
}

// ArchiveRestore targets an isolated recovery area that must never become active.
type ArchiveRestore struct {
	ID         string
	Target     string
	Current    func(context.Context, string, string) bool
	ReadBack   func(context.Context, string, string) (s.Manifest, []s.Item, error)
	Quarantine func(context.Context, string, s.Plan) error
}

func (a ArchiveDeployment) run(ctx context.Context, environment string, live func() bool) error {
	job, p := a.Job, a.Policy
	current := job.Catalog.Current
	if a.Environment != environment || p.Zone != environment || job.Catalog.Zone != environment ||
		p.Every <= 0 || p.Retention <= 0 || current == nil || (a.Backup == nil) == (a.Restore == nil) {
		return errLaunch
	}
	job.Catalog.Current = func() bool {
		return live() && current() && live()
	}
	if a.Backup != nil {
		b := *a.Backup
		if b.Record == nil || !job.Catalog.Current() {
			return errLaunch
		}
		state, count, err := job.Backup(ctx, p, b.Manual)
		if !job.Catalog.Current() || err != nil {
			return errLaunch
		}
		err = b.Record(ctx, state, count)
		if !job.Catalog.Current() || err != nil {
			return errLaunch
		}
		return nil
	}
	r := *a.Restore
	if !archiveText(r.ID) || !archiveText(r.Target) || r.Target == environment ||
		r.Current == nil || r.ReadBack == nil || r.Quarantine == nil {
		return errLaunch
	}
	isolated := func(call context.Context, zone, target string) bool {
		return zone == environment && target == r.Target && job.Catalog.Current() &&
			r.Current(call, zone, target) && job.Catalog.Current()
	}
	if !isolated(ctx, environment, r.Target) {
		return errLaunch
	}
	_, err := job.Restore(ctx, p, r.ID, r.Target, isolated, r.ReadBack, r.Quarantine)
	if !isolated(ctx, environment, r.Target) || err != nil {
		return errLaunch
	}
	return nil
}
