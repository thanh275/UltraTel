package storage

import (
	"maps"
	"time"
	c "ultratel.local/chat/internal/chatcore"
	m "ultratel.local/chat/internal/messages"
)

// @H2b F1c
// A grant is scoped to one live reference, not ownership of the physical file.
type Grant struct {
	Viewer                  c.Key
	Reference, Room, Device, Session string
	Epoch, RoomVersion      uint64
	Until                   time.Time
	Revoked                 bool
}
type Ref struct {
	ID, Room, Message, Object string
	Seq, Version              uint64
	Expires                   time.Time
	Revoked                   bool
	Hidden                    map[c.Key]bool
}
type Permit struct {
	Zone, Object, Version, Reference, Method string
	Viewer                                   c.Key
	Device, Session                          string
	ReferenceVersion, RoomVersion            uint64
	Epoch                                    uint64
	Part                                     int
	Offset, Bytes                            int64
	Until                                    time.Time
}

func earlier(a, b time.Time) time.Time {
	if !b.IsZero() && b.Before(a) {
		return b
	}
	return a
}
func AuthorizeObject(a c.Actor, room c.Room, msg m.Message, ref Ref, g Grant, o Object, zone string, ttl time.Duration) (Permit, error) {
	if a.Authorize()!=nil || g.Session=="" || g.Session!=a.Ticket.Session || !msg.Live(a, room) || !o.available(zone) || g.Revoked || ref.Revoked || ref.Hidden[a.Key()] || g.Viewer != a.Key() || g.Device != a.Ticket.Scope.Device || g.Epoch != a.Ticket.Epoch || g.Epoch == 0 || g.RoomVersion != room.Version || g.Room != room.ID || ref.Room != room.ID || ref.ID == "" || ref.ID != g.Reference || ref.ID != msg.Media.Grant || ref.Message != msg.ID || ref.Seq != msg.Seq || ref.Object != o.ID || o.ID != msg.Media.Object || ref.Version == 0 || ttl <= 0 || ttl > 5*time.Minute || g.Until.IsZero() {
		return Permit{}, c.Denied
	}
	end := earlier(earlier(earlier(a.At.Add(ttl), g.Until), msg.Expires), ref.Expires)
	if !end.After(a.At) {
		return Permit{}, c.Denied
	}
	return Permit{Zone: zone, Object: o.ID, Version: o.Version, Method: "GET", Session:g.Session, ReferenceVersion:ref.Version, RoomVersion:room.Version, Viewer: a.Key(), Device: g.Device, Epoch: g.Epoch, Reference: ref.ID, Bytes: o.Cipher, Until: end}, nil
}

// Authority comes from a validated deletion plan (C4), never a client-supplied scope.
func Revoke(r Ref, expected uint64, viewer c.Key, all bool) (Ref, error) {
	if r.Version != expected || expected == 0 || r.ID == "" || (!all && !viewer.Valid()) {
		return Ref{}, c.Stale
	}
	if r.Revoked || !all && r.Hidden[viewer] {
		return r, nil
	}
	n, e := c.Next(expected)
	if e != nil {
		return Ref{}, e
	}
	r.Version = n
	if all {
		r.Revoked = true
	} else {
		r.Hidden = maps.Clone(r.Hidden)
		if r.Hidden == nil {
			r.Hidden = map[c.Key]bool{}
		}
		r.Hidden[viewer] = true
	}
	return r, nil
}
