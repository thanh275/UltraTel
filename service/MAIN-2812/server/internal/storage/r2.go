package storage

import (
	"time"
	c "ultratel.local/chat/internal/chatcore"
)

// @H2a
const MaxFile int64 = 2_000_000_000

type Object struct {
	Zone, ID, Version, Room, Kind, Hold, Upload string
	Owner                                       c.Key
	Plain, Cipher, Chunk                        int64
	Parts                                       int
	Expires                                     time.Time
	Ready, Fenced, Deleted                      bool
}

func (o Object) validLayout() bool {
	return o.Plain >= 1 && o.Plain <= MaxFile && o.Cipher > o.Plain && o.Chunk > 0 &&
		o.Parts >= 1 && o.Parts <= 10000 && int64(o.Parts) == 1+(o.Cipher-1)/o.Chunk
}

func (o Object) available(zone string) bool {
	return o.ID != "" && zone != "" && o.Zone == zone && o.Version != "" && o.Ready && !o.Fenced && !o.Deleted && o.validLayout()
}

type Part struct {
	Number        int
	Offset, Bytes int64
	Verified      bool
}

// Evidence must come from the private bucket, not client headers or an ETag alone.
type Evidence struct {
	Zone, Object, Upload, Version string
	Parts                         []Part
	Cipher                        int64
	Integrity, Immutable          bool
}

func Begin(a c.Actor, r c.Room, o Object, zone string) (Object, error) {
	seat, ok := r.Seat(a.Key())
	if !ok || !seat.MaySend || r.Check(a) != nil || r.Kind == c.Official || r.ID != o.Room || o.Owner != a.Key() || o.Zone != zone || zone == "" || o.ID == "" || o.Upload == "" || o.Hold == "" || o.Version != "" || o.Ready || o.Fenced || o.Deleted || !o.Expires.After(a.At) {
		return Object{}, c.Denied
	}
	switch o.Kind {
	case "image", "video", "file", "voice":
	default:
		return Object{}, c.Invalid
	}
	if !o.validLayout() {
		return Object{}, c.Invalid
	}
	return o, nil
}
func PutPart(a c.Actor, r c.Room, o Object, zone string, num int, ttl time.Duration) (Permit, error) {
	if _, e := Begin(a, r, o, zone); e != nil {
		return Permit{}, e
	}
	if ttl <= 0 || ttl > 5*time.Minute || num < 1 || num > o.Parts {
		return Permit{}, c.Invalid
	}
	off := int64(num-1) * o.Chunk
	return Permit{Zone: zone, Object: o.ID, Version: o.Upload, Method: "PUT", Session:a.Ticket.Session, Viewer: a.Key(), Device: a.Ticket.Scope.Device, Epoch: a.Ticket.Epoch, Part: num, Offset: off, Bytes: min(o.Chunk, o.Cipher-off), Until: earlier(o.Expires, a.At.Add(ttl))}, nil
}
func Complete(a c.Actor, r c.Room, o Object, zone string, b Evidence) (Object, error) {
	if _, e := Begin(a, r, o, zone); e != nil {
		return Object{}, e
	}
	if !b.Integrity || !b.Immutable || b.Zone != zone || b.Upload != o.Upload || b.Object != o.ID || b.Cipher != o.Cipher || len(b.Parts) != o.Parts || b.Version == "" {
		return Object{}, c.Stale
	}
	for i, v := range b.Parts {
		p, e := PutPart(a, r, o, zone, i+1, time.Minute)
		if e != nil || !v.Verified || v.Number != p.Part || v.Offset != p.Offset || v.Bytes != p.Bytes {
			return Object{}, c.Stale
		}
	}
	o.Ready = true
	o.Version = b.Version
	return o, nil
}

// @H2c
// Lock object + reference index before fencing. Prevent new grants, commits and copies.
type Census struct {
	Zone, Object, Version, Upload string
	Complete, NoPendingWrites     bool
	LiveRefs, ActiveLeases        int
	At                            time.Time
	LastPermit                    time.Time
}
type Deletion struct {
	Zone, Object, Version, Upload string
	Absent, MultipartClosed       bool
	Checked                       time.Time
}

func Fence(o Object, census Census) (Object, error) {
	s := census
	if !s.Complete || !s.NoPendingWrites || s.At.IsZero() || s.At.Before(s.LastPermit) || s.Zone == "" || s.Zone != o.Zone || s.Object == "" || s.Object != o.ID || s.Version != o.Version || s.Upload == "" || s.Upload != o.Upload || s.LiveRefs != 0 || s.ActiveLeases != 0 || o.Expires.IsZero() || s.At.Before(o.Expires) || o.Deleted {
		return Object{}, c.Stale
	}
	o.Fenced = true
	return o, nil
}
func Confirm(o Object, s Census, d Deletion) (Object, error) {
	if !o.Fenced || !d.Absent || !d.MultipartClosed || d.Zone != o.Zone || d.Object != o.ID || d.Version != o.Version || d.Upload != o.Upload || d.Checked.Before(o.Expires) || d.Checked.After(s.At) || d.Checked.Before(s.LastPermit) {
		return Object{}, c.Stale
	}
	if _, e := Fence(o, s); e != nil {
		return Object{}, e
	}
	o.Deleted = true
	o.Ready = false
	return o, nil
}
