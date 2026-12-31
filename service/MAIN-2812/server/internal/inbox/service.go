package inbox

import (
	"maps"
	"sort"
	"time"
	c "ultratel.local/chat/internal/chatcore"
	p "ultratel.local/chat/internal/profile"
	rr "ultratel.local/chat/internal/restart"
)

type Flags struct {
	Viewer                  c.Key
	Room                    string
	Pinned, Muted, Reminder bool
	ReadThrough, Revision   uint64
}
type PreviewItem struct {
	Seq                       uint64
	Sender                    c.Key
	At, Expires               time.Time
	Kind, Status, EnvelopeRef string
	Removed, Hidden           bool
}
type Source struct {
	Room                              c.Room
	Restart                           *rr.Route
	Flags                             Flags
	PolicyRevision                    uint64 // Authoritative retention policy version.
	Title, Avatar, Activity, DraftRef string
	Last                              PreviewItem
	Unread                            int
	Dropped                           bool
	ActivityBy                        c.Key
}

// Projection only: never include member maps, history or attachment bytes in a row.
type Row struct {
	Room, Kind, Title, Avatar, Status, LastKind, PreviewRef, SenderName, Activity, DraftRef string
	At                                                                                      time.Time
	Revision, PolicyRevision                                                                uint64
	Unread                                                                                  int
	Pinned, Muted, Reminder, Stranger                                                       bool
	Online                                                                                  *bool
	Last                                                                                    *time.Time
	MemberCount                                                                             int
}

func Preview(a c.Actor, r c.Room, items []PreviewItem) ([]PreviewItem, error) {
	if r.Check(a) != nil {
		return nil, c.Denied
	}
	out := []PreviewItem{}
	for _, x := range items {
		if x.Hidden || !r.CanSee(a.Key(), x.Seq) || !x.Expires.IsZero() && !a.At.Before(x.Expires) {
			continue
		}
		if x.Removed {
			x = PreviewItem{Seq: x.Seq, At: x.At, Kind: "removed", Removed: true}
		}
		out = append(out, x)
	}
	return out, nil
}
func row(a c.Actor, d p.Directory, s Source) (Row, bool) {
	r := s.Room
	me := a.Key()
	f := s.Flags
	if s.Dropped || r.Check(a) != nil || f.Viewer != me || f.Room != r.ID || s.Unread < 0 {
		return Row{}, false
	}
	y := Row{Room: r.ID, Kind: r.Kind, Title: s.Title, Avatar: s.Avatar, Revision: f.Revision, PolicyRevision: s.PolicyRevision, Unread: s.Unread, Pinned: f.Pinned, Muted: f.Muted, Reminder: f.Reminder, DraftRef: s.DraftRef}
	items, e := Preview(a, r, []PreviewItem{s.Last})
	if e != nil {
		return Row{}, false
	}
	if route := s.Restart; route != nil {
		if r.Kind != c.Direct || route.Room.ID != r.ID || route.Room.Version != r.Version || route.Room.Kind != r.Kind || !maps.Equal(route.Room.Members, r.Members) {
			return Row{}, false
		}
		var latestVisible uint64
		if len(items) > 0 && !items[0].Removed {
			latestVisible = items[0].Seq
		}
		view, err := route.Present(a, d, latestVisible)
		if err != nil {
			return Row{}, false
		}
		y.Title = view.Name
		y.Avatar = view.Avatar
		y.Stranger = view.Stranger
		if route.Frozen {
			y.DraftRef = ""
		}
	} else if r.Kind == c.Direct {
		for _, seat := range r.Members {
			if seat.Cutover != 0 {
				return Row{}, false
			}
		}
		peer, ok := r.Peer(me)
		if !ok {
			return Row{}, false
		}
		y.Title = ""
		y.Avatar = ""
		person, e := d.Project(a, peer)
		if e == nil {
			y.Title = person.Name
			y.Avatar = person.Avatar
			y.Online = person.Online
			if (person.Online == nil || !*person.Online) && person.Last != nil && !person.Last.After(a.At) {
				y.Last = person.Last
			}
			y.Stranger = !d.People[me].Contacts[peer]
		}
	}
	if r.Kind == c.Group {
		for k := range r.Members {
			if _, ok := r.Seat(k); ok {
				y.MemberCount++
			}
		}
	}
	if _, ok := r.Seat(s.ActivityBy); s.Restart == nil && (r.Kind == c.Direct || r.Kind == c.Group) && ok && s.ActivityBy != me && (s.Activity == "typing" || s.Activity == "recording") && d.ResolvePolicy(s.ActivityBy, me, p.Online) {
		y.Activity = s.Activity
	}
	if len(items) > 0 {
		x := items[0]
		y.LastKind = x.Kind
		y.PreviewRef = x.EnvelopeRef
		y.At = x.At
		y.Status = x.Status
		if r.Kind == c.Group && !x.Removed {
			if person, e := d.Project(a, x.Sender); e == nil {
				y.SenderName = person.Name
			}
		}
	}
	return y, true
}

type Page struct {
	Rows  []Row
	More  bool
	After string
}

func LoadInbox(a c.Actor, d p.Directory, sources []Source, after string, limit int) (Page, error) {
	if a.Authorize() != nil || !d.Live(a.Key()) {
		return Page{}, c.Denied
	}
	if limit <= 0 || limit > 100 {
		return Page{}, c.Invalid
	}
	rows := []Row{}
	seen := map[string]bool{}
	savedSeen := false
	for _, s := range sources {
		if y, ok := row(a, d, s); ok {
			if y.Kind == c.Saved {
				seat, active := s.Room.Seat(a.Key())
				if savedSeen || !active || seat.Role != c.Owner || len(s.Room.Members) != 1 {
					return Page{}, c.Stale
				}
				savedSeen = true
			}
			if seen[y.Room] {
				return Page{}, c.Stale
			}
			seen[y.Room] = true
			rows = append(rows, y)
		}
	}
	sort.Slice(rows, func(i, j int) bool {
		x, y := rows[i], rows[j]
		if x.Pinned != y.Pinned {
			return x.Pinned
		}
		if !x.At.Equal(y.At) {
			return x.At.After(y.At)
		}
		return x.Room < y.Room
	})
	if after != "" {
		if !seen[after] {
			return Page{}, c.Stale
		}
		for i, r := range rows {
			if r.Room == after {
				rows = rows[i+1:]
				break
			}
		}
	}
	out := Page{Rows: rows}
	if len(rows) > limit {
		out.Rows = rows[:limit:limit]
		out.After = rows[limit-1].Room
		out.More = true
	}
	return out, nil
}
func ApplyFlags(a c.Actor, r c.Room, previous Flags, revision uint64, action string, latestVisible uint64) (Flags, error) {
	if r.Check(a) != nil || previous.Room != r.ID || previous.Viewer != a.Key() {
		return previous, c.Denied
	}
	if previous.Revision != revision {
		return previous, c.Stale
	}
	n, e := c.Next(revision)
	if e != nil {
		return previous, e
	}
	f := previous
	switch action {
	case "pin":
		f.Pinned = true
	case "unpin":
		f.Pinned = false
	case "mute":
		f.Muted = true
	case "unmute":
		f.Muted = false
	case "read":
		if latestVisible > 0 && !r.CanSee(a.Key(), latestVisible) {
			return previous, c.Denied
		}
		f.Reminder = false
		f.ReadThrough = max(f.ReadThrough, latestVisible)
	case "unread":
		f.Reminder = true
	default:
		return previous, c.Invalid
	}
	f.Revision = n
	return f, nil
}
func Saved(a c.Actor, id string) (c.Room, error) {
	if a.Authorize() != nil || id == "" {
		return c.Room{}, c.Denied
	}
	return c.Room{ID: id, Kind: c.Saved, Version: 1, Members: map[c.Key]c.Seat{a.Key(): {Active: true, MaySend: true, Role: c.Owner}}}, nil
}
