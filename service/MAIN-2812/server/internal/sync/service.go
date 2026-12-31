package sync

import (
	"sort"
	"time"
	c "ultratel.local/chat/internal/chatcore"
	m "ultratel.local/chat/internal/messages"
	p "ultratel.local/chat/internal/profile"
)

// All cursor records are resolved by a trusted store, not decoded user offsets.
type Cursor struct {
	Viewer                     c.Key
	Room, Device, Session      string
	Epoch, RoomVersion, Before uint64
	Search                     bool
}

func token(a c.Actor, r c.Room, before uint64, search bool) Cursor {
	return Cursor{a.Key(), r.ID, a.Ticket.Scope.Device, a.Ticket.Session, a.Ticket.Epoch, r.Version, before, search}
}

type Window struct {
	Items []m.View
	Next  *Cursor
	More  bool
}

func history(a c.Actor, d p.Directory, r c.Room, all []m.Message, cur *Cursor, limit int, initial bool) (Window, error) {
	if r.Check(a) != nil || !d.Live(a.Key()) {
		return Window{}, c.Denied
	}
	if limit < 1 || limit > 100 {
		return Window{}, c.Invalid
	}
	if cur != nil && (*cur != token(a, r, cur.Before, !initial) || cur.Before == 0) {
		return Window{}, c.Stale
	}
	lookup := map[string]m.Message{}
	seqs := map[uint64]bool{}
	visible := []m.Message{}
	for _, msg := range all {
		if msg.Room != r.ID {
			continue
		}
		if _, dupe := lookup[msg.ID]; dupe || seqs[msg.Seq] {
			return Window{}, c.Stale
		}
		seqs[msg.Seq] = true
		lookup[msg.ID] = msg
		if cur != nil && msg.Seq >= cur.Before || !msg.Access(a, r) {
			continue
		}
		visible = append(visible, msg)
	}
	sort.Slice(visible, func(i, j int) bool { return visible[i].Seq > visible[j].Seq })
	var out Window
	floor := a.At.Add(-24 * time.Hour)
	for i, msg := range visible {
		if len(out.Items) == limit || initial && cur == nil && msg.Sent.Before(floor) {
			before := msg.Seq + 1
			if i > 0 {
				before = visible[i-1].Seq
			}
			if before == 0 {
				return Window{}, c.Stale
			}
			v := token(a, r, before, !initial)
			out.Next = &v
			out.More = true
			break
		}
		src := lookup[msg.Quote.Source]
		v, e := m.Project(a, d, r, msg, &src)
		if e != nil {
			return Window{}, e
		}
		out.Items = append(out.Items, v)
	}
	return out, nil
}
func Page(a c.Actor, d p.Directory, r c.Room, all []m.Message, cur *Cursor, limit int) (Window, error) {
	return history(a, d, r, all, cur, limit, true)
}

// Search is a request for another authorized page. No search terms on the wire.
func SearchPage(a c.Actor, d p.Directory, r c.Room, all []m.Message, cur *Cursor, limit int) (Window, error) {
	return history(a, d, r, all, cur, limit, false)
}

type Draft struct {
	Owner    c.Key
	Room     string
	Revision uint64
	Text     c.Sealed
}

func SaveDraft(a c.Actor, r c.Room, old Draft, version uint64, body c.Sealed) (Draft, error) {
	if r.Check(a) != nil || r.Kind == c.Official || !r.Members[a.Key()].MaySend {
		return old, c.Denied
	}
	if old.Revision != version || version != 0 && (old.Owner != a.Key() || old.Room != r.ID) {
		return old, c.Stale
	}
	if body != (c.Sealed{}) && !body.Bound(a.Key(), r.ID, "draft_text") {
		return old, c.Invalid
	}
	v, e := c.Next(version)
	if e != nil {
		return old, e
	}
	return Draft{a.Key(), r.ID, v, body}, nil
}
func ClearSentDraft(a c.Actor, r c.Room, old Draft, matching uint64) (Draft, error) {
	if matching == 0 || matching != old.Revision {
		return old, nil
	}
	return SaveDraft(a, r, old, matching, c.Sealed{})
}

// A contiguous, recipient-scoped stream of invalidations. Content must be
// re-projected through current permissions, not cached from a historical event.
type Event struct {
	ID, Subject, Kind, Room  string
	Owner                    c.Key
	Seq, Version, MessageSeq uint64
}
type Resume struct {
	Viewer          c.Key
	Device, Session string
	Epoch, Through  uint64
}
type Delta struct {
	More     bool
	Events   []Event
	Next     Resume
	Snapshot bool
}

func stream(a c.Actor, pos uint64) Resume {
	return Resume{a.Key(), a.Ticket.Scope.Device, a.Ticket.Session, a.Ticket.Epoch, pos}
}
func ResumeFromCursor(a c.Actor, prev *Resume, earliest, latest uint64, batch []Event, rooms map[string]c.Room) (Delta, error) {
	if a.Authorize() != nil {
		return Delta{}, c.Denied
	}
	if len(batch) > 100 {
		return Delta{}, c.Invalid
	}
	if prev == nil {
		return Delta{Next: stream(a, latest), Snapshot: true}, nil
	}
	if *prev != stream(a, prev.Through) || prev.Through > latest {
		return Delta{}, c.Stale
	}
	if earliest > 0 && prev.Through < earliest-1 {
		return Delta{Next: stream(a, latest), Snapshot: true}, nil
	}
	out := Delta{Next: *prev}
	ids := map[string]Event{}
	bySeq := map[uint64]string{}
	sorted := append([]Event(nil), batch...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Seq < sorted[j].Seq })
	for _, event := range sorted {
		if event.Owner != a.Key() || event.ID == "" || event.Version == 0 || event.Subject == "" || event.Seq == 0 || event.Seq > latest {
			return Delta{}, c.Stale
		}
		if old, ok := ids[event.ID]; ok && event != old {
			return Delta{}, c.Stale
		}
		if id, ok := bySeq[event.Seq]; ok && id != event.ID {
			return Delta{}, c.Stale
		}
		ids[event.ID] = event
		bySeq[event.Seq] = event.ID
		if event.Seq <= out.Next.Through {
			continue
		}
		if event.Seq != out.Next.Through+1 {
			return Delta{Next: stream(a, latest), Snapshot: true}, nil
		}
		out.Next.Through = event.Seq
		switch event.Kind {
		case "message.removed", "conversation.cleared", "device.revoked", "privacy.changed", "policy.changed", "profile.changed", "settings.changed", "contact.changed", "contact.joined", "consent.changed", "notice.created", "target.changed": // allow invalidation only, never return body
		case "quota.changed", "quota.reserved", "object.staged", "object.ready", "reference.revoked":
			if event.Room != "" || event.MessageSeq != 0 {
				return Delta{}, c.Invalid
			}
		case "peer.restarted":
			if event.Room == "" || event.Subject != event.Room || event.MessageSeq != 0 {
				return Delta{}, c.Invalid
			}
			r, ok := rooms[event.Room]
			if !ok || r.Kind != c.Direct || r.ID != event.Room || r.Version != event.Version || r.Check(a) != nil {
				return Delta{Next: stream(a, latest), Snapshot: true}, nil
			}
			other, ok := r.Peer(a.Key())
			if !ok || r.Members[other].Cutover == 0 || r.Members[other].Cutover <= r.Members[a.Key()].Cutover {
				return Delta{Next: stream(a, latest), Snapshot: true}, nil
			}
		case "group.changed", "group.policy", "group.joined":
			if event.Room == "" || event.Subject != event.Room {
				return Delta{}, c.Invalid
			}
			r, ok := rooms[event.Room]
			if !ok || r.ID != event.Room || r.Check(a) != nil {
				return Delta{Next: stream(a, latest), Snapshot: true}, nil
			}
		case "attachment.committed":
			if event.Room == "" || event.MessageSeq == 0 {
				return Delta{}, c.Invalid
			}
			fallthrough
		case "message.created", "message.edited", "message.changed", "read.changed", "draft.changed", "inbox.changed", "retention.changed":
			r, ok := rooms[event.Room]
			if !ok || r.ID != event.Room || r.Check(a) != nil || event.MessageSeq != 0 && !r.CanSee(a.Key(), event.MessageSeq) {
				return Delta{Next: stream(a, latest), Snapshot: true}, nil
			}
		default:
			return Delta{}, c.Invalid
		}
		out.Events = append(out.Events, event)
	}
	if out.Next.Through == prev.Through && out.Next.Through < latest {
		return Delta{Next: stream(a, latest), Snapshot: true}, nil
	}
	out.More = out.Next.Through < latest
	return out, nil
}

// Repository issues opaque handles for this cursor. Text never enters this API.
type GlobalCursor struct {
	Position       Resume
	CatalogVersion uint64
	Room           string
	Within         *Cursor
}
type GlobalWindow struct {
	Items []m.View
	Next  *GlobalCursor
	More  bool
}

func SearchAll(a c.Actor, d p.Directory, catalog uint64, rooms map[string]c.Room, items map[string][]m.Message, cur *GlobalCursor, limit int) (GlobalWindow, error) {
	if a.Authorize() != nil || !d.Live(a.Key()) {
		return GlobalWindow{}, c.Denied
	}
	if catalog == 0 || limit < 1 || limit > 100 {
		return GlobalWindow{}, c.Invalid
	}
	names := []string{}
	for id, r := range rooms {
		if r.ID == id && r.Check(a) == nil {
			names = append(names, id)
		}
	}
	sort.Strings(names)
	pos := 0
	var within *Cursor
	if cur != nil {
		pos = sort.SearchStrings(names, cur.Room)
		if cur.Position != stream(a, 0) || cur.CatalogVersion != catalog || pos >= len(names) || names[pos] != cur.Room {
			return GlobalWindow{}, c.Stale
		}
		within = cur.Within
	}
	var out GlobalWindow
	for ; pos < len(names); pos++ {
		id := names[pos]
		if len(out.Items) == limit {
			out.More = true
			out.Next = &GlobalCursor{stream(a, 0), catalog, id, nil}
			break
		}
		page, e := SearchPage(a, d, rooms[id], items[id], within, limit-len(out.Items))
		if e != nil {
			return GlobalWindow{}, e
		}
		out.Items = append(out.Items, page.Items...)
		if page.More {
			out.More = true
			out.Next = &GlobalCursor{stream(a, 0), catalog, id, page.Next}
			break
		}
		within = nil
	}
	return out, nil
}
