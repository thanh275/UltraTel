package mac

import (
	"time"

	s "ultratel.local/chat/snapshot"
)

// CycleHost supplies a trusted, nondecreasing canonical clock and current
// availability, including verified encryption and private storage conditions.
// Lease excludes all other cycles for the zone, independently of Vault.Lock.
// Pin holds an immutable server snapshot and its blocks until released.
// Every non-nil release must be callable once, even on acquisition failure.
type CycleHost interface {
	Lease(zone string) (release func(), err error)
	Now() time.Time
	Availability(zone string) (Availability, error)
	Pin(zone string) (manifest s.Manifest, release func(), err error)
}

// CycleStore returns verified receipts with their original watermarks and
// complete older history. A zero latest receipt means no backup exists.
// CompareAndSet atomically persists next and preserves history only when the
// durable latest receipt still equals previous. Success confirms durability.
// The host must reconcile uncertain commits or publishes, including crashes,
// before admitting another cycle. Never blindly retry an ambiguous operation.
type CycleStore interface {
	Verified(zone string) (latest s.Receipt, older []s.Receipt, err error)
	CompareAndSet(zone string, previous, next s.Receipt) error
}

func validCycleReceipt(r s.Receipt, zone string, now time.Time) bool {
	// Every valid manifest contains at least db, config and ledger blocks.
	return r.Environment == zone && r.Snapshot != "" && !r.At.IsZero() &&
		!r.At.After(now) && r.Items >= 3 && r.Bytes >= int64(r.Items)
}

// RunCycle handles scheduled ticks and catch-up unless manual is explicitly set.
// It returns the last confirmed status and a report-only retention count.
// Not-due and unready cycles leave the verified receipt unchanged.
func RunCycle(p Policy, manual bool, h CycleHost, store CycleStore, v Vault) (Status, int, error) {
	if p.Zone == "" || p.Every <= 0 || p.Retention <= 0 || h == nil || store == nil {
		return Status{}, 0, s.Err
	}
	release, err := h.Lease(p.Zone)
	if release != nil {
		defer release()
	}
	if err != nil || release == nil {
		return Status{}, 0, s.Err
	}
	prev, older, err := store.Verified(p.Zone)
	if err != nil {
		return Status{}, 0, s.Err
	}
	a, availabilityErr := h.Availability(p.Zone)
	if availabilityErr != nil {
		a = Availability{}
	}
	a.Now, a.Last, a.Manual = h.Now(), time.Time{}, manual
	if a.Now.IsZero() {
		return Status{}, 0, s.Err
	}
	if prev != (s.Receipt{}) || len(older) != 0 {
		if !validCycleReceipt(prev, p.Zone, a.Now) {
			return Status{}, 0, s.Err
		}
		a.Last = prev.At
	}
	state := Report(p, a)
	if availabilityErr != nil {
		return state, 0, s.Err
	}
	seen := map[string]bool{prev.Snapshot: true}
	for _, r := range older {
		if seen[r.Snapshot] || !validCycleReceipt(r, p.Zone, a.Now) ||
			!r.At.Before(prev.At) || r.Watermark > prev.Watermark {
			return state, 0, s.Err
		}
		seen[r.Snapshot] = true
	}
	if !state.Due || !state.Ready {
		if a.Last.IsZero() {
			return state, 0, nil
		}
		ids, err := Candidates(p, a.Now, prev, older)
		return state, len(ids), err
	}
	if v == nil {
		return state, 0, s.Err
	}
	m, unpin, err := h.Pin(p.Zone)
	if unpin != nil {
		defer unpin()
	}
	if err != nil || unpin == nil || seen[m.ID] || !m.At.After(a.Last) || m.Ledger < prev.Watermark {
		return state, 0, s.Err
	}
	now := h.Now()
	if now.IsZero() || now.Before(a.Now) || m.At.After(now) {
		return state, 0, s.Err
	}
	a.Now = now
	next, err := Capture(p, a, m, v)
	if err != nil {
		return state, 0, s.Err
	}
	now = h.Now()
	if now.IsZero() || now.Before(a.Now) || next.At.After(now) {
		return state, 0, s.Err
	}
	if !a.Last.IsZero() {
		older = append([]s.Receipt{prev}, older...)
	}
	ids, err := Candidates(p, now, next, older)
	if err != nil || store.CompareAndSet(p.Zone, prev, next) != nil {
		return state, 0, s.Err
	}
	a.Now, a.Last, a.Manual = now, next.At, false
	return Report(p, a), len(ids), nil
}
