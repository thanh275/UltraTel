package control

import (
	"sort"
	"time"

	"ultratel.local/chat/internal/access"
	"ultratel.local/chat/internal/devices"
	"ultratel.local/chat/internal/identity"
	"ultratel.local/chat/internal/notify"
)

// LoginStore follows PINStore's locking, binding and result recheck contract.
// On a fresh operation, invoke the callback synchronously once with a unique,
// stable server-generated event ID for either wrong_pin or new_device.
// Atomically commit the mutation, result, PIN alerts and login notices or roll
// back on error. Never invoke the callback or replan either outbox on replay.
// Deliver only after commit with a fresh registry on every attempt.
type LoginStore interface {
	OnceLogin(Input, func(Snapshot, time.Time, string) (Mutation, []notify.PINAlert, []LoginNotice, error)) (Result, error)
}

// LoginNotice binds one new_device event to one recipient session.
// Actions must refetch the device list and check the target and revision.
type LoginNotice struct {
	envelope notify.Envelope
	to       devices.Ticket
}

// Values returns copies for the durable outbox.
func (n LoginNotice) Values() (notify.Envelope, devices.Ticket) {
	return n.envelope, n.to
}

// Deliver rechecks the committed notice against a fresh registry on each retry.
func (n LoginNotice) Deliver(r devices.Registry, at time.Time, sink notify.Channel) error {
	return notify.Deliver(r, n.envelope, n.to, at, sink)
}

type loginPINStore struct {
	store LoginStore
}

func (p loginPINStore) OncePIN(in Input, apply func(Snapshot, time.Time, string) (Mutation, []notify.PINAlert, error)) (Result, error) {
	if p.store == nil || apply == nil {
		return Result{}, identity.Unavailable
	}
	return p.store.OnceLogin(in, func(s Snapshot, at time.Time, id string) (Mutation, []notify.PINAlert, []LoginNotice, error) {
		m, alerts, err := apply(s, at, id)
		if err != nil {
			return Mutation{}, nil, nil, err
		}
		if in.NewSession == "" || m.Reply.Status != access.Open {
			for _, ev := range m.Outbox {
				if ev.Kind == "new_device" {
					return Mutation{}, nil, nil, identity.Stale
				}
			}
			return m, alerts, nil, nil
		}
		r := m.Next.Registry
		ticket := m.Reply.Ticket
		if id == "" || len(alerts) != 0 || len(m.Outbox) != 1 ||
			m.Outbox[0] != r.Event("new_device", in.Scope.Device) ||
			ticket.Scope != in.Scope || ticket.Session != in.NewSession || !r.Authorize(ticket, at) {
			return Mutation{}, nil, nil, identity.Stale
		}
		notices, err := planLoginNotices(r, id, m.Outbox[0])
		if err != nil {
			return Mutation{}, nil, nil, err
		}
		m.Outbox = nil
		return m, nil, notices, nil
	})
}

func planLoginNotices(r devices.Registry, id string, ev devices.Event) ([]LoginNotice, error) {
	keys := make([]string, 0, len(r.Machines))
	for key := range r.Machines {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	seen := make(map[string]bool, len(keys))
	notices := make([]LoginNotice, 0)
	for _, key := range keys {
		d := r.Machines[key]
		if d.Session == "" {
			continue
		}
		to := devices.Ticket{Scope: r.Scope(key), Session: d.Session, Epoch: d.Epoch}
		if key == "" || d.ID != key || !to.Scope.Valid() || d.Epoch == 0 || seen[d.Session] {
			return nil, identity.Stale
		}
		seen[d.Session] = true
		if key == ev.Target || d.Remote || d.Revoked {
			continue
		}
		if !r.Current(to) {
			return nil, identity.Stale
		}
		notices = append(notices, LoginNotice{
			envelope: notify.Envelope{ID: id, Session: d.Session, Event: ev},
			to:       to,
		})
	}
	return notices, nil
}

// UnlockWithDeviceNotices binds fresh login notices and PIN alerts to one transaction.
func UnlockWithDeviceNotices(store LoginStore, in Input, proof access.Verifier) (Result, error) {
	if store == nil {
		return Result{}, identity.Unavailable
	}
	return UnlockWithAlerts(loginPINStore{store: store}, in, proof)
}
