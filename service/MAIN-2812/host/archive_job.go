package host

import (
	"context"
	"io"
	"os"
	"reflect"
	"slices"
	"time"

	s "ultratel.local/chat/snapshot"
	mac "ultratel.local/mac/mac"
)

// ArchiveJob is provisioned for one authenticated peer and zone. Current
// must attest the exclusive encrypted volume and peer throughout the job.
// Authority is independently authenticated. Allow and AllowRestore consume
// fresh, exact MFA grants atomically. The supervisor retains ownership of Root.
type ArchiveJob struct {
	Root         *os.Root
	Catalog      ArchiveCatalog
	Environment  mac.CycleEnvironment
	Authority    mac.Authority
	Source       func(context.Context, string, string, s.Item) (io.ReadCloser, error)
	Lock         func(context.Context, string) (func(), error)
	History      func(context.Context, string) ([]s.Receipt, error)
	AppendCAS    func(context.Context, string, s.Receipt, s.Receipt) error
	Allow        func(context.Context, mac.Policy, bool) error
	AllowRestore func(context.Context, mac.Policy, string, string) error
}

func archiveJobNil(x any) bool {
	if x == nil {
		return true
	}
	v := reflect.ValueOf(x)
	switch v.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Ptr, reflect.Slice:
		return v.IsNil()
	}
	return false
}

func (j ArchiveJob) bind(ctx context.Context, p mac.Policy) (ArchiveCatalog, error) {
	c := j.Catalog
	if !archiveLive(ctx) || j.Root == nil || !archiveText(p.Zone) || c.Zone != p.Zone ||
		p.Every <= 0 || p.Retention <= 0 || c.Current == nil || c.Now == nil || c.Open == nil ||
		j.History == nil || archiveJobNil(j.Environment) || archiveJobNil(j.Authority) {
		return ArchiveCatalog{}, s.Err
	}
	deadline, ok := ctx.Deadline()
	if !ok || !time.Now().Before(deadline) {
		return ArchiveCatalog{}, s.Err
	}
	live := func() bool {
		if !archiveLive(ctx) || !time.Now().Before(deadline) || !j.Catalog.Current() || !archiveLive(ctx) {
			return false
		}
		info, err := j.Root.Stat(".")
		return err == nil && archiveOwnedStat(info) != nil && info.Mode() == os.ModeDir|0700 && archiveLive(ctx) && time.Now().Before(deadline)
	}
	c.Current = live
	if !live() {
		return ArchiveCatalog{}, s.Err
	}
	a, err := j.Environment.Availability(p.Zone)
	if err != nil || !a.Encrypted || !a.Private || !a.Online || !live() {
		return ArchiveCatalog{}, s.Err
	}
	c.Now = func() time.Time {
		if !live() {
			return time.Time{}
		}
		now := j.Catalog.Now()
		if !live() {
			return time.Time{}
		}
		return now
	}
	guard := func(f func([]byte) ([]byte, error)) func([]byte) ([]byte, error) {
		return func(data []byte) ([]byte, error) {
			if !live() {
				return nil, s.Err
			}
			out, err := f(data)
			if err != nil || !live() {
				return nil, s.Err
			}
			return out, nil
		}
	}
	c.Open = guard(c.Open)
	if c.Seal != nil {
		c.Seal = guard(c.Seal)
	}
	return c, nil
}

type archiveJobGuard struct {
	job  ArchiveJob
	zone string
	live func() bool
}

func (g archiveJobGuard) Lease(zone string) (func(), error) {
	if zone != g.zone || !g.live() {
		return nil, s.Err
	}
	release, err := g.job.Environment.Lease(zone)
	if err != nil || release == nil || !g.live() {
		if release != nil {
			release()
		}
		return nil, s.Err
	}
	return release, nil
}

func (g archiveJobGuard) Now() time.Time {
	if !g.live() {
		return time.Time{}
	}
	now := g.job.Environment.Now()
	if !g.live() {
		return time.Time{}
	}
	return now
}

func (g archiveJobGuard) Availability(zone string) (mac.Availability, error) {
	if zone != g.zone || !g.live() {
		return mac.Availability{}, s.Err
	}
	a, err := g.job.Environment.Availability(zone)
	if err != nil || !a.Encrypted || !a.Private || !g.live() {
		return mac.Availability{}, s.Err
	}
	return a, nil
}

func (g archiveJobGuard) PinSnapshot(zone string) (s.Manifest, func(), error) {
	if zone != g.zone || !g.live() {
		return s.Manifest{}, nil, s.Err
	}
	m, release, err := g.job.Authority.PinSnapshot(zone)
	if err != nil || release == nil || m.Environment != zone || !g.live() {
		if release != nil {
			release()
		}
		return s.Manifest{}, nil, s.Err
	}
	m.Items = slices.Clone(m.Items)
	return m, release, nil
}

func (g archiveJobGuard) Head(zone string) (uint64, error) {
	if zone != g.zone || !g.live() {
		return 0, s.Err
	}
	head, err := g.job.Authority.Head(zone)
	if err != nil || !g.live() {
		return 0, s.Err
	}
	return head, nil
}

func (g archiveJobGuard) Reconcile(m s.Manifest, actual []s.Item) (s.Plan, error) {
	if m.Environment != g.zone || !g.live() {
		return s.Plan{}, s.Err
	}
	m.Items = slices.Clone(m.Items)
	plan, err := g.job.Authority.Reconcile(m, slices.Clone(actual))
	if err != nil || !g.live() {
		return s.Plan{}, s.Err
	}
	plan.Remove = slices.Clone(plan.Remove)
	plan.Retain = slices.Clone(plan.Retain)
	return plan, nil
}

func (j ArchiveJob) Backup(ctx context.Context, p mac.Policy, manual bool) (state mac.Status, count int, err error) {
	defer func() {
		if recover() != nil {
			state, count, err = mac.Status{}, 0, s.Err
		}
	}()
	if j.Allow == nil || j.Source == nil || j.Lock == nil || j.AppendCAS == nil || j.Catalog.Seal == nil {
		return mac.Status{}, 0, s.Err
	}
	c, err := j.bind(ctx, p)
	if err != nil {
		return mac.Status{}, 0, s.Err
	}
	v, err := NewArchiveVault(ctx, j.Root, c, j.Source, j.Lock)
	if err != nil {
		return mac.Status{}, 0, s.Err
	}
	defer v.Abort()
	store, err := NewArchiveStore(ctx, j.Root, c, j.History, j.AppendCAS)
	if err != nil {
		return mac.Status{}, 0, s.Err
	}
	g := archiveJobGuard{job: j, zone: p.Zone, live: c.Current}
	used := false
	allow := func(call context.Context, policy mac.Policy, bit bool) error {
		if used || policy != p || bit != manual || !g.live() {
			return s.Err
		}
		used = true
		if j.Allow(call, policy, bit) != nil || !g.live() {
			return s.Err
		}
		return nil
	}
	state, count, err = mac.RunBackupJob(ctx, p, manual, g, store, v, g, allow)
	if err != nil || !used || !g.live() {
		return mac.Status{}, 0, s.Err
	}
	return state, count, nil
}

func (j ArchiveJob) Restore(ctx context.Context, p mac.Policy, id, target string, current func(context.Context, string, string) bool, readBack func(context.Context, string, string) (s.Manifest, []s.Item, error), quarantine func(context.Context, string, s.Plan) error) (plan s.Plan, err error) {
	defer func() {
		if recover() != nil {
			plan, err = s.Plan{}, s.Err
		}
	}()
	if !archiveText(id) || !archiveText(target) || target == p.Zone || current == nil || readBack == nil || quarantine == nil || j.AllowRestore == nil {
		return s.Plan{}, s.Err
	}
	c, err := j.bind(ctx, p)
	if err != nil {
		return s.Plan{}, s.Err
	}
	// The history adapter has no write capability during recovery.
	store, err := NewArchiveStore(ctx, j.Root, c, j.History, func(context.Context, string, s.Receipt, s.Receipt) error { return s.Err })
	if err != nil {
		return s.Plan{}, s.Err
	}
	latest, older, err := store.Verified(p.Zone)
	if err != nil || !c.Current() {
		return s.Plan{}, s.Err
	}
	receipt := latest
	if receipt.Snapshot != id {
		for _, r := range older {
			if r.Snapshot == id {
				receipt = r
				break
			}
		}
	}
	if receipt.Snapshot != id || receipt.Environment != p.Zone {
		return s.Plan{}, s.Err
	}
	name, err := c.name(id)
	if err != nil {
		return s.Plan{}, s.Err
	}
	disk := archiveDisk{root: j.Root, live: c.Current}
	data, err := disk.read(name, archiveMetadataLimit)
	if err != nil || !disk.active() {
		return s.Plan{}, s.Err
	}
	record, err := c.decode(id, data)
	if err != nil || record.Receipt != receipt || !disk.active() {
		return s.Plan{}, s.Err
	}
	for _, item := range record.Manifest.Items {
		if ok, err := disk.verify(item); err != nil || !ok {
			return s.Plan{}, s.Err
		}
	}
	live := func() bool {
		return c.Current() && current(ctx, p.Zone, target) && c.Current()
	}
	if !live() {
		return s.Plan{}, s.Err
	}
	v := &IsolatedArchive{
		Context: ctx, Zone: p.Zone, Target: target, Snapshot: record.Manifest,
		Current: func(_ context.Context, zone, dst string) bool {
			return zone == p.Zone && dst == target && live()
		},
		ReadBack: readBack, Quarantine: quarantine,
	}
	g := archiveJobGuard{job: j, zone: p.Zone, live: live}
	used := false
	allow := func(call context.Context, policy mac.Policy, snapshot, dst string) error {
		if used || policy != p || snapshot != id || dst != target || !live() {
			return s.Err
		}
		used = true
		if j.AllowRestore(call, policy, snapshot, dst) != nil || !live() {
			return s.Err
		}
		return nil
	}
	plan, err = mac.RunRestoreJob(ctx, p, record.Manifest, target, v, g, allow)
	if err != nil || !used || !live() {
		return s.Plan{}, s.Err
	}
	return plan, nil
}
