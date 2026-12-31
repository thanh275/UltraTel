package control

import (
	"time"

	"ultratel.local/chat/internal/access"
	"ultratel.local/chat/internal/devices"
	"ultratel.local/chat/internal/identity"
	"ultratel.local/chat/internal/notify"
)

// DeviceRecognition resolves authenticated enrollment for the account,
// generation and operation. The supplied scope has its Device cleared.
// Return the canonical ID or a fresh server-assigned ID for an unrecognized
// install. Never derive either ID from a client-supplied device ID.
// The OS may lose recognition on reinstall.
type DeviceRecognition interface {
	Recognize(scope access.Scope, operation string) (id string, recognized bool, err error)
}

type boundLoginStore struct {
	store      LoginStore
	in         Input
	id         string
	recognized bool
}

func (b boundLoginStore) OnceLogin(in Input, apply func(Snapshot, time.Time, string) (Mutation, []notify.PINAlert, []LoginNotice, error)) (Result, error) {
	if in != b.in || apply == nil {
		return Result{}, identity.Denied
	}
	return b.store.OnceLogin(in, func(s Snapshot, at time.Time, eventID string) (Mutation, []notify.PINAlert, []LoginNotice, error) {
		r := s.Registry
		if r.Scope(b.id) != in.Scope {
			return Mutation{}, nil, nil, identity.Stale
		}
		d, exists := r.Machines[b.id]
		if exists != b.recognized || (exists && (d.ID != b.id || d.Revision == 0)) {
			return Mutation{}, nil, nil, identity.Stale
		}
		if exists && d.Remote {
			return Mutation{}, nil, nil, identity.Denied
		}
		return apply(s, at, eventID)
	})
}

// UnlockBoundLogin accepts fresh sign-ins only. Trusted enrollment and the
// store must commit the binding atomically with device creation, including a
// pending device created on a wrong PIN, so later operations recognize it.
// Replays must validate the binding and current restrictions even when the
// store returns a cached result without invoking the callback.
func UnlockBoundLogin(store LoginStore, in Input, proof access.Verifier, binding DeviceRecognition) (Result, error) {
	if store == nil || proof == nil || binding == nil || !in.Scope.Valid() ||
		in.NewSession == "" || in.Operation == "" || in.Current != (devices.Ticket{}) {
		return Result{}, identity.Denied
	}
	scope := in.Scope
	scope.Device = ""
	id, recognized, err := binding.Recognize(scope, in.Operation)
	if err != nil {
		return Result{}, err
	}
	if id == "" || id != in.Scope.Device {
		return Result{}, identity.Denied
	}
	return UnlockWithDeviceNotices(boundLoginStore{
		store: store, in: in, id: id, recognized: recognized,
	}, in, proof)
}
