package notify

import (
	"sort"
	"time"

	"ultratel.local/chat/internal/devices"
	"ultratel.local/chat/internal/identity"
)

// PINAlert binds one originating event to one original destination session.
type PINAlert struct {
	envelope Envelope
	to       devices.Ticket
}

// Values returns copies for durable storage in the trusted outbox.
func (a PINAlert) Values() (Envelope, devices.Ticket) {
	return a.envelope, a.to
}

func uniqueSessions(r devices.Registry) bool {
	seen := make(map[string]struct{}, len(r.Machines))
	for _, d := range r.Machines {
		if d.Session == "" {
			continue
		}
		if _, exists := seen[d.Session]; exists {
			return false
		}
		seen[d.Session] = struct{}{}
	}
	return true
}

// PlanPINAlerts uses the trusted Unlock transaction snapshot and its originating
// event ID. Persist each envelope and ticket atomically with the mutation and
// dispatch only after commit. Never build plans from client DTOs or replan retries.
func PlanPINAlerts(r devices.Registry, id string, ev devices.Event) ([]PINAlert, error) {
	if !uniqueSessions(r) {
		return nil, identity.Denied
	}
	target, ok := r.Machines[ev.Target]
	scope := r.Scope(ev.Target)
	if id == "" || !scope.Valid() || ev.Account != r.Owner.ID || ev.Generation != r.Owner.Generation ||
		!ok || target.ID != ev.Target || ev.Revision == 0 || ev.Revision != target.Revision ||
		!target.Attempts.For(scope) || ev.FailNo != target.Attempts.Failures {
		return nil, identity.Stale
	}
	// A previously revoked installation may be the subject of a
	// failed-login warning. It is never a recipient or an active ticket.
	if ev.Kind != "wrong_pin" || target.Remote || target.Unlocked || target.Revoked && !target.PendingRetry() ||
		!(ev.FailNo == 1 || ev.FailNo == 2 || ev.FailNo == 5 || ev.FailNo == 10 || ev.FailNo >= 15) {
		return nil, identity.Denied
	}

	plan := make([]PINAlert, 0)
	for key, d := range r.Machines {
		if key == "" || key == ev.Target || d.ID != key || d.Session == "" || d.Remote || d.Revoked {
			continue
		}
		to := devices.Ticket{Scope: r.Scope(key), Session: d.Session, Epoch: d.Epoch}
		if !r.Current(to) {
			continue
		}
		plan = append(plan, PINAlert{
			envelope: Envelope{ID: id, Session: d.Session, Event: ev},
			to:       to,
		})
	}
	sort.Slice(plan, func(i, j int) bool {
		return plan[i].to.Scope.Device < plan[j].to.Scope.Device
	})
	return plan, nil
}

// Deliver rechecks the original ticket against the fresh registry on every retry.
func (a PINAlert) Deliver(r devices.Registry, at time.Time, sink Channel) error {
	if !uniqueSessions(r) {
		return identity.Denied
	}
	if !r.Current(a.to) {
		return identity.Stale
	}
	if a.envelope.Event.Kind != "wrong_pin" || r.Machines[a.to.Scope.Device].Remote {
		return identity.Denied
	}
	return Deliver(r, a.envelope, a.to, at, sink)
}
