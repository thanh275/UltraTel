package calls

import (
	"cmp"
	"maps"
	"slices"
	"time"
	c "ultratel.local/chat/internal/chatcore"
	r "ultratel.local/chat/internal/retention"
)

// @K1f K1g
// Internal projection. Visibility and chat row use a single key. Never send this object to a client.
type Entry struct {
	// Last committed call revision. Seq is independently allocated from
	// the history stream. A zero value is a legacy entry, not proof of
	// the originating state transition for a newly delivered notice.
	FinalRevision                      uint64
	ID, Room, Mode, Result             string
	Group                              bool
	Host                               c.Key
	Seq                                uint64
	At, Expires                        time.Time
	Seconds                            int64
	Audience, Joined, Declined, Hidden map[c.Key]bool
}
type View struct {
	Call, Room, Mode, Label, Direction, Status string
	At                                         time.Time
	Group                                      bool
	Seconds                                    int64
	Seq                                        uint64
}

func Finish(x Call, seq uint64, cap r.Period) (Entry, error) {
	if seq == 0 || x.Revision == 0 || x.ID == "" || x.Result == "" || x.Ended.IsZero() || x.Ended.Before(x.Created) || x.Ended.Before(x.Started) {
		return Entry{}, c.Invalid
	}
	until, e := cap.End(x.Ended)
	if e != nil {
		return Entry{}, e
	}
	var seconds int64
	if !x.Started.IsZero() {
		seconds = int64(x.Ended.Sub(x.Started) / time.Second)
	}
	return Entry{x.Revision, x.ID, x.Room, x.Mode, x.Result, x.Group, x.Host, seq, x.Created, until, seconds, maps.Clone(x.Audience), maps.Clone(x.Joined), maps.Clone(x.Declined), map[c.Key]bool{}}, nil
}
func (x Entry) visible(a c.Actor, room c.Room) bool {
	k := a.Key()
	return a.Authorize() == nil && x.ID != "" && x.Room == room.ID && x.Group == (room.Kind == c.Group) && x.Audience[k] && !x.Hidden[k] && room.CanSee(k, x.Seq) && (x.Expires.IsZero() || a.At.Before(x.Expires))
}

// @K1f
// Invoke for both tab and chat; label is resolved for this viewer only after the gate.
func ProjectHistory(a c.Actor, room c.Room, x Entry, label string) (View, error) {
	if !x.visible(a, room) || label == "" {
		return View{}, c.Denied
	}
	k := a.Key()
	s, dir := x.Result, "in"
	if k == x.Host {
		dir = "out"
	} else if x.Declined[k] {
		s = "declined"
	} else if !x.Joined[k] && (s == "unanswered" || s == "cancelled" || s == "completed") {
		s = "missed"
	}
	return View{x.ID, x.Room, x.Mode, label, dir, s, x.At, x.Group, x.Seconds, x.Seq}, nil
}

type Page struct {
	Items         []View
	Through, Next uint64
}

func CallHistory(a c.Actor, rooms map[string]c.Room, entries map[string]Entry, labels map[string]string, through, before uint64) (Page, error) {
	if a.Authorize() != nil {
		return Page{}, c.Denied
	}
	out := Page{Through: through}
	for id, x := range entries {
		if id != x.ID || x.Seq > through || before != 0 && x.Seq >= before {
			continue
		}
		if v, e := ProjectHistory(a, rooms[x.Room], x, labels[x.ID]); e == nil {
			out.Items = append(out.Items, v)
		}
	}
	slices.SortFunc(out.Items, func(l, h View) int { return cmp.Compare(h.Seq, l.Seq) })
	if len(out.Items) > 100 {
		out.Items = out.Items[:100]
		out.Next = out.Items[99].Seq
	}
	return out, nil
}

type Erasure struct {
	Call, Room string
	Seq        uint64
	Viewer     c.Key
}
type Removal struct {
	Changed map[string]Entry
	Tombs   []Erasure
}

// All refers to the caller's authorized snapshot up to Through, never the next incoming call.
func RemoveHistory(a c.Actor, rooms map[string]c.Room, entries map[string]Entry, ids []string, all, both bool, through uint64) (Removal, error) {
	if a.Authorize() != nil || through == 0 || all && both || all == (len(ids) > 0) || len(ids) > 500 {
		return Removal{}, c.Invalid
	}
	selected := map[string]bool{}
	for _, id := range ids {
		if selected[id] || id == "" {
			return Removal{}, c.Invalid
		}
		selected[id] = true
	}
	out := Removal{Changed: map[string]Entry{}}
	for id, x := range entries {
		if !all && !selected[id] {
			continue
		}
		room := rooms[x.Room]
		if id != x.ID || x.Seq > through || !x.visible(a, room) {
			if all {
				continue
			}
			return Removal{}, c.Denied
		}
		if both {
			viewer := a.Key()
			peer, ok := room.Peer(viewer)
			if !ok || x.Group || len(x.Audience) != 2 || !x.Audience[viewer] || !x.Audience[peer] ||
				(x.Host != viewer && x.Host != peer) {
				return Removal{}, c.Denied
			}
		}
		x.Hidden = maps.Clone(x.Hidden)
		if x.Hidden == nil {
			x.Hidden = map[c.Key]bool{}
		}
		for k, included := range x.Audience {
			if included && (both || k == a.Key()) && !x.Hidden[k] {
				x.Hidden[k] = true
				out.Tombs = append(out.Tombs, Erasure{x.ID, x.Room, x.Seq, k})
			}
		}
		out.Changed[id] = x
		delete(selected, id)
	}
	if len(selected) > 0 {
		return Removal{}, c.Denied
	}
	return out, nil
}

// @K1f K1g
func ExpireHistory(entries map[string]Entry, at time.Time, retired c.Key) Removal {
	out := Removal{Changed: map[string]Entry{}}
	for id, x := range entries {
		expired := !x.Expires.IsZero() && !at.Before(x.Expires)
		if !expired && !x.Audience[retired] {
			continue
		}
		x.Hidden = maps.Clone(x.Hidden)
		if x.Hidden == nil {
			x.Hidden = map[c.Key]bool{}
		}
		for k := range x.Audience {
			if !x.Hidden[k] && (expired || k == retired) {
				x.Hidden[k] = true
				out.Tombs = append(out.Tombs, Erasure{x.ID, x.Room, x.Seq, k})
			}
		}
		out.Changed[id] = x
	}
	return out
}
