package host

import (
	"bytes"
	"context"
	"os"
	"slices"
	"sync/atomic"
	"time"

	s "ultratel.local/chat/snapshot"
	mac "ultratel.local/mac/mac"
)

type archiveStore struct {
	ctx       context.Context
	disk      archiveDisk
	catalog   ArchiveCatalog
	history   func(context.Context, string) ([]s.Receipt, error)
	appendCAS func(context.Context, string, s.Receipt, s.Receipt) error
	busy      atomic.Bool
	uncertain bool
}

func NewArchiveStore(ctx context.Context, root *os.Root, catalog ArchiveCatalog, history func(context.Context, string) ([]s.Receipt, error), appendCAS func(context.Context, string, s.Receipt, s.Receipt) error) (mac.CycleStore, error) {
	if !archiveLive(ctx) || root == nil || !archiveText(catalog.Zone) || catalog.Current == nil ||
		catalog.Now == nil || catalog.Open == nil || history == nil || appendCAS == nil {
		return nil, s.Err
	}
	live := func() bool {
		return archiveLive(ctx) && catalog.Current() && archiveLive(ctx)
	}
	a := &archiveStore{
		ctx: ctx, disk: archiveDisk{root: root, live: live}, catalog: catalog,
		history: history, appendCAS: appendCAS,
	}
	a.catalog.Current = live
	var last time.Time
	a.catalog.Now = func() time.Time {
		if !live() {
			return time.Time{}
		}
		now := catalog.Now().UTC()
		if !live() || now.IsZero() || now.Before(last) {
			return time.Time{}
		}
		last = now
		return now
	}
	a.catalog.Open = func(data []byte) ([]byte, error) {
		if !live() {
			return nil, s.Err
		}
		plain, err := catalog.Open(data)
		if !live() || err != nil || len(plain) > archiveMetadataLimit {
			return nil, s.Err
		}
		return bytes.Clone(plain), nil
	}
	if _, ok := a.catalog.clock(); !ok || !live() {
		return nil, s.Err
	}
	info, err := root.Stat(".")
	if !live() || err != nil || !info.IsDir() {
		return nil, s.Err
	}
	return a, nil
}

func (a *archiveStore) sealed(r s.Receipt, now time.Time) bool {
	if !a.disk.active() || r.Environment != a.catalog.Zone || r.At.Location() != time.UTC ||
		r.At.IsZero() || r.At.After(now) || r.Items < 3 || r.Bytes < int64(r.Items) {
		return false
	}
	name, err := a.catalog.name(r.Snapshot)
	if err != nil {
		return false
	}
	data, err := a.disk.read(name, archiveMetadataLimit)
	if !a.disk.active() || err != nil {
		return false
	}
	record, err := a.catalog.decode(r.Snapshot, data)
	return a.disk.active() && err == nil && record.Receipt == r
}

func (a *archiveStore) verified(zone string) ([]s.Receipt, error) {
	if a.uncertain || zone != a.catalog.Zone || !a.disk.active() {
		return nil, s.Err
	}
	rows, err := a.history(a.ctx, zone)
	rows = slices.Clone(rows)
	if !a.disk.active() || err != nil {
		return nil, s.Err
	}
	now, ok := a.catalog.clock()
	if !ok || !a.disk.active() {
		return nil, s.Err
	}
	seen := make(map[string]bool, len(rows))
	for i, r := range rows {
		if seen[r.Snapshot] || i > 0 && (!r.At.Before(rows[i-1].At) || r.Watermark > rows[i-1].Watermark) || !a.sealed(r, now) {
			return nil, s.Err
		}
		seen[r.Snapshot] = true
	}
	if !a.disk.active() {
		return nil, s.Err
	}
	return rows, nil
}

func (a *archiveStore) Verified(zone string) (s.Receipt, []s.Receipt, error) {
	if a == nil || !a.busy.CompareAndSwap(false, true) {
		return s.Receipt{}, nil, s.Err
	}
	defer a.busy.Store(false)
	rows, err := a.verified(zone)
	if err != nil {
		return s.Receipt{}, nil, s.Err
	}
	if len(rows) == 0 {
		return s.Receipt{}, nil, nil
	}
	return rows[0], rows[1:], nil
}

func (a *archiveStore) CompareAndSet(zone string, previous, next s.Receipt) error {
	if a == nil || !a.busy.CompareAndSwap(false, true) {
		return s.Err
	}
	defer a.busy.Store(false)
	old, err := a.verified(zone)
	if err != nil {
		return s.Err
	}
	var latest s.Receipt
	if len(old) != 0 {
		latest = old[0]
	}
	if previous != latest || !next.At.After(previous.At) || next.Watermark < previous.Watermark {
		return s.Err
	}
	for _, r := range old {
		if r.Snapshot == next.Snapshot {
			return s.Err
		}
	}
	now, ok := a.catalog.clock()
	if !ok || !a.sealed(next, now) || !a.disk.active() {
		return s.Err
	}
	err = a.appendCAS(a.ctx, zone, previous, next)
	if !a.disk.active() || err != nil {
		a.uncertain = true
		return s.Err
	}
	rows, err := a.verified(zone)
	if err != nil || len(rows) != len(old)+1 || rows[0] != next || !slices.Equal(rows[1:], old) || !a.disk.active() {
		a.uncertain = true
		return s.Err
	}
	return nil
}
