package devices

import (
	"sort"
	"strings"
	"time"
	"ultratel.local/chat/internal/access"
	"ultratel.local/chat/internal/identity"
	"unicode/utf8"
)

type Info struct {
	Name, OS, Build, IP, Region string
	Platform                    identity.Platform
	LoginAt, LastSeen           time.Time
}
type Device struct {
	Info                      Info
	ID, Session               string
	Revision, Epoch           uint64
	Remote, Revoked, Unlocked bool
	Attempts                  access.Attempt
}
type Ticket struct {
	Scope   access.Scope
	Session string
	Epoch   uint64
}
type Registry struct {
	Owner    identity.Owner
	Machines map[string]Device
	EraseSet bool
}

func (r Registry) Scope(id string) access.Scope {
	return access.Scope{Account: r.Owner.ID, Device: id, Generation: r.Owner.Generation, PinEpoch: r.Owner.PinEpoch}
}
func (r Registry) State(id string) access.State {
	s := r.Scope(id)
	d, ok := r.Machines[id]
	if !ok {
		d.Attempts = access.Attempt{Account: s.Account, Device: id, Generation: s.Generation}
	}
	return access.State{Scope: s, Attempts: d.Attempts, Remote: d.Remote, Revoked: ok && d.Revoked, EraseSet: r.EraseSet}
}
func (r Registry) Current(t Ticket) bool {
	d, ok := r.Machines[t.Scope.Device]
	return ok && d.ID == t.Scope.Device && d.Session != "" && d.Session == t.Session && d.Epoch == t.Epoch && d.Epoch > 0 && t.Scope.Valid() && t.Scope == r.Scope(d.ID) && !d.Revoked
}
func (r Registry) Authorize(t Ticket, at time.Time) bool {
	return r.Current(t) && r.Machines[t.Scope.Device].Unlocked && r.State(t.Scope.Device).Block(at) == access.Open
}
func (r Registry) Copy() Registry {
	c := r
	c.Machines = make(map[string]Device, len(r.Machines))
	for k, v := range r.Machines {
		c.Machines[k] = v
	}
	return c
}

// Called inside the same transaction as a successful proof, never from a request body.
func (r *Registry) Admit(s access.Scope, session string, info Info, at time.Time) (Ticket, error) {
	empty := Ticket{}
	if !s.Valid() || r.Scope(s.Device) != s || session == "" || r.Machines == nil || (!info.Platform.Mobile() && !info.Platform.Desktop()) {
		return empty, identity.Denied
	}
	state := r.State(s.Device)
	state.Revoked = false // fresh flow only; the old session is never reused
	if state.Block(at) != access.Open {
		return empty, identity.Denied
	}
	for _, v := range r.Machines {
		if v.Session == session {
			return empty, identity.Stale
		}
	}
	d := r.Machines[s.Device]
	d.ID = s.Device
	d.Epoch++
	d.Revision++
	if d.Epoch == 0 || d.Revision == 0 {
		return empty, identity.Unavailable
	}
	d.Session = session
	d.Revoked = false
	d.Unlocked = true
	d.Attempts = access.Attempt{Account: s.Account, Device: s.Device, Generation: s.Generation}
	info.LoginAt = at
	info.LastSeen = at
	d.Info = info
	r.Machines[d.ID] = d
	return Ticket{Scope: s, Session: d.Session, Epoch: d.Epoch}, nil
}
func (r *Registry) Relock(t Ticket) error {
	if !r.Current(t) {
		return identity.Stale
	}
	d := r.Machines[t.Scope.Device]
	d.Epoch++
	if d.Epoch == 0 {
		return identity.Stale
	}
	d.Unlocked = false
	r.Machines[d.ID] = d
	return nil
}
func (r *Registry) Reopen(t Ticket, at time.Time) (Ticket, error) {
	if !r.Current(t) || r.State(t.Scope.Device).Block(at) != access.Open {
		return Ticket{}, identity.Denied
	}
	d := r.Machines[t.Scope.Device]
	d.Epoch++
	if d.Epoch == 0 {
		return Ticket{}, identity.Stale
	}
	d.Unlocked = true
	d.Attempts = access.Attempt{Account: t.Scope.Account, Device: d.ID, Generation: t.Scope.Generation}
	d.Info.LastSeen = at
	r.Machines[d.ID] = d
	t.Epoch = d.Epoch
	return t, nil
}

type View struct {
	Info                              Info
	ID                                string
	Current, Remote, Revoked, Pending bool
	Revision, Failures                uint64
}

// Sessionless remote locks survive an already-authorized cutover. They
// are persisted revocations. Only a different current device may release
// the remote lock. The revoked installation still needs a fresh admission.
func (r Registry) RetiredLock(d Device) bool {
	return r.Owner.Generation > 1 && r.Owner.PinEpoch > 1 && d.ID != "" &&
		d.Session == "" && !d.Unlocked && d.Revoked && d.Remote &&
		d.Epoch > 0 && d.Revision > 0 && !d.Info.LoginAt.IsZero() &&
		d.Attempts.For(r.Scope(d.ID)) && d.Attempts.Failures == 0 && d.Attempts.Until.IsZero()
}
func (r Registry) List(t Ticket, at time.Time, onlyLocked bool) ([]View, error) {
	if !r.Authorize(t, at) {
		return nil, identity.Denied
	}
	out := []View{}
	for key, d := range r.Machines {
		if key == "" || d.ID != key || d.Revision == 0 || !d.Attempts.For(r.Scope(key)) {
			return nil, identity.Stale
		}
		// Retain a blocked device even after session revocation. It can only be released.
		pending := d.PendingRetry() || d.Session == "" && d.Attempts.Failures > 0 && !d.Revoked
		if (d.Session == "" && !pending && !r.RetiredLock(d)) || (d.Revoked && !d.Remote && !pending) || (onlyLocked && !d.Remote) {
			continue
		}
		out = append(out, View{d.Info, d.ID, t.Scope.Device == d.ID, d.Remote, d.Revoked, pending, d.Revision, d.Attempts.Failures})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Current != out[j].Current {
			return out[i].Current
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

type Event struct {
	Kind, Account, Target        string
	Generation, Revision, FailNo uint64
}

func (r Registry) Event(kind, id string) Event {
	return Event{Kind: kind, Account: r.Owner.ID, Target: id, Generation: r.Owner.Generation, Revision: r.Machines[id].Revision}
}

type Action struct {
	Target, Kind, Name string
	Revision           uint64
}

// Apply on a copy. The caller must persist registry, revocation and outbox atomically.
func (r Registry) ApplyDeviceAction(actor Ticket, a Action, at time.Time) (Registry, []Event, error) {
	if !r.Authorize(actor, at) {
		return r, nil, identity.Denied
	}
	d, ok := r.Machines[a.Target]
	if !ok || d.Revision != a.Revision || d.ID != a.Target || a.Revision == 0 {
		return r, nil, identity.Stale
	}
	if d.Session == "" {
		pending := (d.PendingRetry() || !d.Revoked && !d.Unlocked && d.Attempts.Failures > 0) && (a.Kind == "lock" || a.Kind == "unlock")
		release := a.Kind == "unlock" && r.RetiredLock(d)
		if !pending && !release {
			return r, nil, identity.Denied
		}
	}
	self := d.ID == actor.Scope.Device
	if (self && a.Kind != "rename" && a.Kind != "revoke_others") || (!self && a.Kind == "revoke_others") {
		return r, nil, identity.Denied
	}
	c := r.Copy()
	events := []Event{}
	change := func(v Device, kind string) error {
		v.Revision++
		if v.Revision == 0 {
			return identity.Unavailable
		}
		if kind != "renamed" {
			v.Unlocked = false
			v.Epoch++
			if v.Epoch == 0 {
				return identity.Unavailable
			}
		}
		c.Machines[v.ID] = v
		events = append(events, c.Event(kind, v.ID))
		return nil
	}
	if a.Kind == "revoke_others" {
		keys := make([]string, 0, len(r.Machines))
		for key, v := range r.Machines {
			if key == "" || key != v.ID {
				return r, nil, identity.Stale
			}
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			v := r.Machines[key]
			if v.ID != d.ID && !v.Revoked && v.Session != "" {
				v.Revoked = true
				if err := change(v, "revoked"); err != nil {
					return r, nil, err
				}
			}
		}
		return c, events, nil
	}
	if d.Revoked && !(a.Kind == "unlock" && d.Remote) && !(a.Kind == "lock" && d.PendingRetry()) {
		return r, nil, identity.Denied
	}
	var kind string
	switch a.Kind {
	case "rename":
		name := strings.TrimSpace(a.Name)
		if name == "" || !utf8.ValidString(name) || strings.ContainsAny(name, "\r\n") {
			return r, nil, identity.Denied
		}
		d.Info.Name = name
		kind = "renamed"
	case "lock":
		if d.Remote {
			return r, nil, identity.Stale
		}
		d.Remote = true
		kind = "locked"
	case "unlock":
		if !d.Remote {
			return r, nil, identity.Stale
		}
		d.Remote = false
		kind = "released"
	case "revoke":
		d.Revoked = true
		kind = "revoked"
	default:
		return r, nil, identity.Denied
	}
	if err := change(d, kind); err != nil {
		return r, nil, err
	}
	if d.Session == "" || (d.Revoked && (kind == "released" || kind == "locked")) {
		// Only the lock record changes. A revoked channel is not woken.
		return c, nil, nil
	}
	return c, events, nil
}

// From a freshly authenticated device transport (not a ticket or public device id).
// Return a locked handle only; refresh is not a PIN check or a way to clear a ban.
func (r *Registry) RefreshLocked(scope access.Scope, session string, revision uint64, at time.Time) (Ticket, access.Status, error) {
	d, ok := r.Machines[scope.Device]
	if !ok || !scope.Valid() || r.Scope(scope.Device) != scope || d.ID != scope.Device || d.Session == "" || d.Session != session || d.Revoked || d.Revision != revision || revision == 0 || at.IsZero() {
		return Ticket{}, access.Stale, identity.Stale
	}
	status := r.State(d.ID).Block(at)
	if status != access.Open {
		return Ticket{}, status, nil
	}
	if d.Epoch == 0 || d.Epoch == ^uint64(0) {
		return Ticket{}, access.Stale, identity.Stale
	}
	d.Unlocked = false
	d.Epoch++
	r.Machines[d.ID] = d
	// access.Open here means the gate accepts digits, NOT content access.
	return Ticket{Scope: scope, Session: session, Epoch: d.Epoch}, status, nil
}
