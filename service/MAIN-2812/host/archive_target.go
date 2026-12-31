package host

import (
	"context"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"

	s "ultratel.local/chat/snapshot"
	mac "ultratel.local/mac/mac"
)

// IsolatedArchive belongs exclusively to the authenticated paired supervisor
// for one mac.RunRestoreJob with an independent remote authority. Do not copy
// or reconfigure it after first use. The supervisor preopens a new private,
// encrypted local volume with exclusive write access. IDs are opaque, never paths.
// ReadBack independently remeasures that volume. Quarantine must atomically
// apply and audit removals on the separate target at the verified ledger,
// without promotion. Both callbacks must stop on cancellation or loss of scope.
type IsolatedArchive struct {
	Context    context.Context
	Zone, Target string
	Snapshot   s.Manifest
	Current    func(context.Context, string, string) bool
	ReadBack   func(context.Context, string, string) (s.Manifest, []s.Item, error)
	Quarantine func(context.Context, string, s.Plan) error

	busy atomic.Bool
	stage archiveStage
	ctx context.Context
	zone, target string
	sealed s.Manifest
	current func(context.Context, string, string) bool
	readBack func(context.Context, string, string) (s.Manifest, []s.Item, error)
	quarantine func(context.Context, string, s.Plan) error
}

var _ mac.IsolatedTarget = (*IsolatedArchive)(nil)

type archiveStage uint8

const (
	archiveNew archiveStage = iota
	archiveReady
	archiveVerified
	archiveMeasured
	archiveApplied
	archiveFailed
)

func archiveLive(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	v := reflect.ValueOf(ctx)
	switch v.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Ptr, reflect.Slice:
		if v.IsNil() {
			return false
		}
	}
	return ctx.Done() != nil && ctx.Err() == nil
}

func (a *IsolatedArchive) matches(m s.Manifest) bool {
	f := a.sealed
	return m.ID == f.ID && m.Environment == f.Environment && m.Build == f.Build &&
		m.Migration == f.Migration && m.At.Equal(f.At) && m.Ledger == f.Ledger &&
		m.DBSeq == f.DBSeq && m.Bytes == f.Bytes && m.Validate(a.zone) == nil &&
		f.Match(m.Items) == nil
}

func (a *IsolatedArchive) bound() bool {
	return a.Zone == a.zone && a.Target == a.target && archiveLive(a.ctx) &&
		archiveLive(a.Context) && a.Context.Done() == a.ctx.Done() && a.matches(a.Snapshot)
}

func (a *IsolatedArchive) active() bool {
	return a.bound() && a.current(a.ctx, a.zone, a.target) && a.bound()
}

// The nonblocking gate rejects concurrent and recursive entry, including from
// callbacks. Each stage is consumed before handing control to trusted code.
func (a *IsolatedArchive) Isolated(zone, target string) bool {
	if a == nil || !a.busy.CompareAndSwap(false, true) {
		return false
	}
	defer a.busy.Store(false)
	stage := a.stage
	a.stage = archiveFailed
	if stage == archiveFailed || zone == "" || target == "" || zone == target ||
		strings.TrimSpace(zone) != zone || strings.TrimSpace(target) != target ||
		zone != a.Zone || target != a.Target {
		return false
	}
	if stage == archiveNew {
		if a.Current == nil || a.ReadBack == nil || a.Quarantine == nil ||
			!archiveLive(a.Context) || a.Snapshot.Validate(zone) != nil {
			return false
		}
		a.ctx, a.zone, a.target = a.Context, zone, target
		a.sealed = a.Snapshot
		a.sealed.Items = slices.Clone(a.Snapshot.Items)
		a.current, a.readBack, a.quarantine = a.Current, a.ReadBack, a.Quarantine
		stage = archiveReady
	}
	if zone != a.zone || target != a.target || !a.active() {
		return false
	}
	a.stage = stage
	return true
}

func (a *IsolatedArchive) Verify(m s.Manifest) error {
	if a == nil || !a.busy.CompareAndSwap(false, true) {
		return s.Err
	}
	defer a.busy.Store(false)
	stage := a.stage
	a.stage = archiveFailed
	if stage != archiveReady {
		return s.Err
	}
	m.Items = slices.Clone(m.Items)
	if !a.active() || !a.matches(m) || !a.active() {
		return s.Err
	}
	a.stage = archiveVerified
	return nil
}

func (a *IsolatedArchive) Measure() ([]s.Item, error) {
	if a == nil || !a.busy.CompareAndSwap(false, true) {
		return nil, s.Err
	}
	defer a.busy.Store(false)
	stage := a.stage
	a.stage = archiveFailed
	if stage != archiveVerified || !a.active() {
		return nil, s.Err
	}
	m, actual, err := a.readBack(a.ctx, a.zone, a.target)
	m.Items = slices.Clone(m.Items)
	actual = slices.Clone(actual)
	if !a.active() || err != nil || !a.matches(m) || a.sealed.Match(actual) != nil || a.ctx.Err() != nil {
		return nil, s.Err
	}
	a.stage = archiveMeasured
	return actual, nil
}

// ApplyAndAudit accepts only the independent authority's plan delivered by
// mac.RunRestoreJob. The supervisor must keep this adapter private to that job.
func (a *IsolatedArchive) ApplyAndAudit(p s.Plan) error {
	if a == nil || !a.busy.CompareAndSwap(false, true) {
		return s.Err
	}
	defer a.busy.Store(false)
	stage := a.stage
	a.stage = archiveFailed
	if stage != archiveMeasured || !p.Quarantined || p.Snapshot != a.sealed.ID || p.Ledger < a.sealed.Ledger {
		return s.Err
	}
	p.Remove = slices.Clone(p.Remove)
	p.Retain = slices.Clone(p.Retain)
	seen := make(map[string]bool)
	for _, ids := range [][]string{p.Remove, p.Retain} {
		for _, id := range ids {
			if id == "" || seen[id] {
				return s.Err
			}
			seen[id] = true
		}
	}
	if !a.active() {
		return s.Err
	}
	err := a.quarantine(a.ctx, a.target, p)
	if !a.active() || err != nil {
		return s.Err
	}
	a.stage = archiveApplied
	return nil
}
