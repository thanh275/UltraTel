package backup

import (
	"sync"
	"time"

	s "ultratel.local/chat/snapshot"
)

// TrustedAdapter is server-owned. Original authenticates the sealed manifest
// independently of the caller. RestoreInputs reads the independent deletion
// ledger and full row inventory from a locked, immutable snapshot, with an
// independently trusted row count and explicit completeness confirmation.
// Now and Head must return fresh authoritative values on every call.
type TrustedAdapter interface {
	Pin(zone string) (Pin, func(), error)
	Original(zone, id string) (manifest s.Manifest, verified bool, err error)
	RestoreInputs(zone, id string) (ledger s.Ledger, rows []s.Row, expectedRows int, complete bool, err error)
	Now() (time.Time, error)
	Head(zone string) (uint64, error)
}

type Authority struct {
	zone    string
	adapter TrustedAdapter
}

func NewAuthority(zone string, adapter TrustedAdapter) (*Authority, error) {
	if zone == "" || adapter == nil {
		return nil, s.Err
	}
	return &Authority{zone: zone, adapter: adapter}, nil
}

// PinSnapshot keeps the pin alive until the Mac finishes the entire capture.
// The caller must invoke the returned idempotent release function.
func (a *Authority) PinSnapshot(zone string) (s.Manifest, func(), error) {
	if a == nil || zone == "" || zone != a.zone || a.adapter == nil {
		return s.Manifest{}, nil, s.Err
	}
	p, release, err := a.adapter.Pin(zone)
	if release == nil {
		return s.Manifest{}, nil, s.Err
	}
	done := sync.OnceFunc(release)
	if err != nil || p.Environment != zone {
		done()
		return s.Manifest{}, nil, s.Err
	}
	m, err := Seal(p)
	if err != nil {
		done()
		return s.Manifest{}, nil, s.Err
	}
	return m, done, nil
}

func (a *Authority) Head(zone string) (uint64, error) {
	if a == nil || zone == "" || zone != a.zone || a.adapter == nil {
		return 0, s.Err
	}
	head, err := a.adapter.Head(zone)
	if err != nil {
		return 0, s.Err
	}
	return head, nil
}

// Reconcile returns only a quarantined plan. It never promotes a restore.
func (a *Authority) Reconcile(m s.Manifest, actual []s.Item) (s.Plan, error) {
	fail := s.Plan{}
	if a == nil || a.adapter == nil || m.Validate(a.zone) != nil {
		return fail, s.Err
	}
	zone := a.zone
	canonical, verified, err := a.adapter.Original(zone, m.ID)
	if err != nil || !verified || canonical.Validate(zone) != nil ||
		canonical.ID != m.ID || canonical.Environment != m.Environment ||
		canonical.Build != m.Build || canonical.Migration != m.Migration ||
		!canonical.At.Equal(m.At) || canonical.Ledger != m.Ledger ||
		canonical.DBSeq != m.DBSeq || canonical.Bytes != m.Bytes ||
		canonical.Match(m.Items) != nil || canonical.Match(actual) != nil {
		return fail, s.Err
	}
	ledger, rows, expectedRows, complete, err := a.adapter.RestoreInputs(zone, canonical.ID)
	if err != nil || !complete || expectedRows != len(rows) {
		return fail, s.Err
	}
	at, err := a.adapter.Now()
	if err != nil || at.IsZero() || at.Before(canonical.At) {
		return fail, s.Err
	}
	head, err := a.Head(zone)
	if err != nil || head != ledger.Latest {
		return fail, s.Err
	}
	plan, err := ReconcileRestore(canonical, zone, at, actual, ledger, rows, expectedRows)
	if err != nil || !plan.Quarantined {
		return fail, s.Err
	}
	current, err := a.Head(zone)
	if err != nil || current != head {
		return fail, s.Err
	}
	return plan, nil
}
