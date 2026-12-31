package m4flow

import (
	"encoding/json"

	"ultratel.local/chat/internal/calls"
	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
)

// CallAccess is scoped and attested by the host with the request context before serving.
type CallAccess interface {
	CallResult
	Ticket() devices.Ticket
	Current() bool
	Resolve(string) (c.Key, error)
	Page(string) (uint64, uint64, error)
	Cursor(uint64, uint64) (string, error)
}

type freshCallStore struct{ *Ledger }

func (s freshCallStore) Atomic(t devices.Ticket, cmd c.Command, change func(Snapshot) (Delta, error)) (c.Receipt, error) {
	fresh := false
	r, err := s.Ledger.Atomic(t, cmd, func(snapshot Snapshot) (Delta, error) {
		fresh = true
		return change(snapshot)
	})
	if err == nil && !fresh {
		return c.Receipt{}, c.Stale
	}
	return r, err
}

func DispatchCall(l *Ledger, a CallAccess, path, key string, body []byte) (out map[string]any, err error) {
	if l == nil || a == nil {
		return nil, c.Unavailable
	}
	t := a.Ticket()
	current := func() bool { return a.Current() && a.Ticket() == t }
	if !current() {
		return nil, c.Denied
	}
	defer func() {
		if !current() {
			out, err = nil, c.Denied
		}
	}()
	in, err := ParseCall(path, t, key, body, a.Resolve, a.Page)
	if err != nil {
		return nil, err
	}
	if !current() {
		return nil, c.Denied
	}
	kind := in.Cmd.Kind
	if kind == "getCall" || kind == "callHistory" {
		v, err := l.Read(t, in)
		if err != nil {
			return nil, err
		}
		switch x := v.(type) {
		case State:
			if kind == "getCall" && x.Call == in.Call {
				return PublicCall(x)
			}
		case calls.Page:
			if kind == "callHistory" {
				return PublicHistory(x, a.Cursor)
			}
		}
		return nil, c.Stale
	}
	readCall := func(id string) (State, error) {
		data, err := json.Marshal(map[string]string{"call": id})
		if err != nil {
			return State{}, err
		}
		query, err := ParseCall("/v1/calls/state", t, "", data, a.Resolve, a.Page)
		if err != nil {
			return State{}, err
		}
		v, err := l.Read(t, query)
		if err != nil {
			return State{}, err
		}
		s, ok := v.(State)
		if !ok || s.Call != id {
			return State{}, c.Stale
		}
		return s, nil
	}
	ending := kind == "manageCallRoom" && in.Action == "end"
	var prior State
	if ending {
		prior, err = readCall(in.Call)
		if err != nil {
			return nil, err
		}
		if !current() {
			return nil, c.Denied
		}
	}
	r, err := Execute(freshCallStore{l}, t, in)
	if err != nil {
		return nil, err
	}
	if !current() {
		return nil, c.Denied
	}
	if r.Command != in.Cmd || r.EventID == "" || r.Revision == 0 || r.Revision > publicMaxInt || !callIdentifier(r.Subject) {
		return nil, c.Stale
	}
	if kind != "startCall" && kind != "openCallRoom" && kind != "expandCall" && r.Subject != in.Cmd.Resource {
		return nil, c.Stale
	}
	switch kind {
	case "issueCallGrant":
		if err := l.InstallIssued(t, r.Command); err != nil {
			return nil, err
		}
		if !current() {
			return nil, c.Denied
		}
		return LiveResult(in, r, a)
	case "reportMedia", "roomTracks":
		return LiveResult(in, r, a)
	case "revokeCallGrant", "declineCall", "endCall", "signalCall", "deleteCallHistory", "leaveCallRoom":
		return map[string]any{"revision": r.Revision}, nil
	}
	if ending {
		return PublicCall(State{
			Call: r.Subject, Room: prior.Room, Mode: prior.Mode, Group: prior.Group,
			Phase: "ended", Revision: r.Revision,
		})
	}
	s, err := readCall(r.Subject)
	if err != nil {
		return nil, err
	}
	return PublicCall(s)
}
