package mac

import (
	"time"

	s "ultratel.local/chat/snapshot"
)

// Authority exposes the trusted server backup authority through an
// authenticated, zone-bound RPC adapter. It provides no promotion operation.
type Authority interface {
	PinSnapshot(zone string) (s.Manifest, func(), error)
	Head(zone string) (uint64, error)
	Reconcile(s.Manifest, []s.Item) (s.Plan, error)
}

type CycleEnvironment interface {
	Lease(zone string) (func(), error)
	Now() time.Time
	Availability(zone string) (Availability, error)
}

type IsolatedTarget interface {
	Isolated(string, string) bool
	Verify(s.Manifest) error
	Measure() ([]s.Item, error)
	ApplyAndAudit(s.Plan) error
}

type protectedCycleHost struct {
	CycleEnvironment
	a Authority
}

func (h protectedCycleHost) Pin(zone string) (s.Manifest, func(), error) {
	return h.a.PinSnapshot(zone)
}

func RunProtectedCycle(p Policy, manual bool, h CycleEnvironment, store CycleStore, v Vault, a Authority) (Status, int, error) {
	if a == nil || h == nil {
		return Status{}, 0, s.Err
	}
	return RunCycle(p, manual, protectedCycleHost{CycleEnvironment: h, a: a}, store, v)
}

type protectedSandbox struct {
	IsolatedTarget
	a Authority
}

func (v protectedSandbox) Head(zone string) (uint64, error) {
	return v.a.Head(zone)
}

func (v protectedSandbox) Reconcile(m s.Manifest, actual []s.Item) (s.Plan, error) {
	return v.a.Reconcile(m, actual)
}

// RestoreProtected applies and audits a quarantined plan without promotion.
func RestoreProtected(p Policy, m s.Manifest, target string, v IsolatedTarget, a Authority) (s.Plan, error) {
	if a == nil || v == nil {
		return s.Plan{}, s.Err
	}
	return Restore(p, m, target, protectedSandbox{IsolatedTarget: v, a: a})
}
