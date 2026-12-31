package control

import (
	"time"

	"ultratel.local/chat/internal/access"
	"ultratel.local/chat/internal/identity"
	"ultratel.local/chat/internal/notify"
)

// PINStore atomically looks up or commits an identical bound operation.
// On a fresh operation, invoke the callback synchronously once with the locked
// snapshot, canonical time and a unique, stable server-generated wrong_pin
// event ID. Commit the mutation, result and original alerts together or roll
// back on error. Never invoke the callback or replan alerts on replay.
// Recheck generation, session, expiry, revocation and the bound result before
// returning, including on replay. Dispatch only committed alerts through
// PINAlert.Deliver with a fresh registry on every delivery attempt.
type PINStore interface {
	OncePIN(Input, func(Snapshot, time.Time, string) (Mutation, []notify.PINAlert, error)) (Result, error)
}

type pinUnit struct {
	store PINStore
	in    Input
}

func (u pinUnit) Once(in Input, apply func(Snapshot, time.Time) (Mutation, error)) (Result, error) {
	if u.store == nil || apply == nil {
		return Result{}, identity.Unavailable
	}
	if in != u.in {
		return Result{}, identity.Stale
	}
	called := false
	return u.store.OncePIN(in, func(s Snapshot, at time.Time, id string) (Mutation, []notify.PINAlert, error) {
		if called || at.IsZero() {
			return Mutation{}, nil, identity.Unavailable
		}
		called = true
		m, err := apply(s, at)
		if err != nil {
			return Mutation{}, nil, err
		}
		for _, ev := range m.Outbox {
			if ev.Kind != "wrong_pin" {
				continue
			}
			if len(m.Outbox) != 1 || ev.Target != in.Scope.Device || id == "" ||
				(m.Reply.Status != access.Wrong && m.Reply.Status != access.Timed) {
				return Mutation{}, nil, identity.Stale
			}
			alerts, err := notify.PlanPINAlerts(m.Next.Registry, id, ev)
			if err != nil {
				return Mutation{}, nil, err
			}
			m.Outbox = nil
			return m, alerts, nil
		}
		return m, nil, nil
	})
}

// UnlockWithAlerts binds PIN alert planning to the Unlock transaction.
func UnlockWithAlerts(store PINStore, in Input, proof access.Verifier) (Result, error) {
	return Unlock(pinUnit{store: store, in: in}, in, proof)
}
