package media

import (
	"sort"
	"time"
	c "ultratel.local/chat/internal/chatcore"
	d "ultratel.local/chat/internal/devices"
	g "ultratel.local/chat/internal/groups"
	m "ultratel.local/chat/internal/messages"
	p "ultratel.local/chat/internal/profile"
	q "ultratel.local/chat/internal/quota"
	rr "ultratel.local/chat/internal/restart"
	r "ultratel.local/chat/internal/retention"
	s "ultratel.local/chat/internal/storage"
)

// @F1b F1a H2a F2b A4c
// All records below come from the locked transaction, never unchecked request fields.
type Context struct {
	Directory           p.Directory
	Room                c.Room
	Members             g.Group
	Policy              q.Policy
	Chat                r.Policy
	Balance             q.Book
	Hold                q.Hold
	Object              s.Object
	Zone                string
	Allocation          m.Allocation
	Ref, Event, Album   string
	Source              *Source
	Restarted           bool
	Route               *rr.Route
	Destination         c.Key
	KeyBound, Unclaimed bool
}
type Source struct {
	Room      c.Room
	Message   m.Message
	Version   uint64
	Reference s.Ref
	Grant     s.Grant
}
type Commit struct {
	Message      m.Message
	Reference    s.Ref
	Book         q.Book
	HideForOwner []string
	Album        string
}

func roomFor(a c.Actor, st Context, kind string) (c.Room, error) {
	room := st.Room
	if room.Kind == c.Group {
		if st.Members.ID != room.ID || st.Members.Version != room.Version || !st.Members.Can(a.Key(), kind, c.Key{}, a.At) {
			return c.Room{}, c.Denied
		}
		room = st.Members.Room(kind, a.At)
	}
	if room.Check(a) != nil || !room.Members[a.Key()].MaySend || !st.Directory.Live(a.Key()) {
		return c.Room{}, c.Denied
	}
	if room.Kind == c.Direct {
		peer, ok := room.Peer(a.Key())
		if !ok || !st.Directory.ResolvePolicy(peer, a.Key(), p.Message) {
			return c.Room{}, c.Denied
		}
	}
	return room, nil
}
func Start(a c.Actor, st Context) (s.Object, error) {
	o := st.Object
	room, e := roomFor(a, st, o.Kind)
	if e != nil {
		return s.Object{}, e
	}
	h := st.Hold
	if st.Balance.Owner != a.Key() || st.Balance.Holds[h.ID] != h || h.ID != o.Hold || h.Kind != o.Kind || h.Owner != a.Key() || h.Bytes != o.Plain || h.Object != o.ID || o.Expires.After(h.Until) {
		return s.Object{}, c.Stale
	}
	return s.Begin(a, room, o, st.Zone)
}
func CommitAttachment(a c.Actor, st Context, in m.Input) (Commit, error) {
	none := Commit{}
	o := st.Object
	h := st.Hold
	room, e := roomFor(a, st, in.Kind)
	if e != nil {
		return none, e
	}
	alloc := st.Allocation
	if !st.KeyBound || !o.Ready || o.Fenced || o.Deleted || o.Version == "" || o.Zone == "" || o.Zone != st.Zone || o.Kind != in.Kind || st.Ref == "" || h.Object != o.ID || h.Bytes != o.Plain || h.Kind != o.Kind || alloc.Policy != st.Chat.Version || st.Album != "" && in.Kind != "image" && in.Kind != "video" {
		return none, c.Stale
	}
	if room.Kind == c.Direct && st.Restarted {
		if st.Route == nil || st.Route.Room.ID != room.ID || st.Route.Accept(a, st.Directory, st.Destination, room.Version, alloc.Seq, 0) != nil {
			return none, c.Denied
		}
		room = st.Route.Room
	}
	alloc.Expires, e = st.Policy.Expiry(in.Kind, room.ID, alloc.Seq, a.At, st.Chat)
	if e != nil {
		return none, e
	}
	in.Media = m.Reference{Object: o.ID, Grant: st.Ref}
	var msg m.Message
	if src := st.Source; src != nil {
		// Sharing the physical object must never reuse a logical grant.
		if st.Ref == src.Reference.ID {
			return none, c.Stale
		}
		if _, e = s.AuthorizeObject(a, src.Room, src.Message, src.Reference, src.Grant, o, st.Zone, time.Minute); e != nil {
			return none, e
		}
		msg, e = m.CopyTo(a, st.Directory, src.Room, room, src.Message, src.Version, in, alloc, false)
	} else {
		if !st.Unclaimed || o.Room != room.ID || o.Hold != h.ID || o.Owner != a.Key() || !o.Expires.After(a.At) {
			return none, c.Stale
		}
		msg, e = m.ApplyMessage(a, st.Directory, room, in, alloc, nil)
	}
	if e != nil {
		return none, e
	}
	ref := s.Ref{ID: st.Ref, Room: room.ID, Message: msg.ID, Object: o.ID, Seq: msg.Seq, Version: 1, Expires: msg.Expires}
	charge := q.Charge{Owner: a.Key(), Ref: ref.ID, Object: o.ID, Kind: o.Kind, Bytes: o.Plain, Sent: a.At, Saved: room.Kind == c.Saved}
	balance, drop, e := q.Settle(a, st.Policy, st.Balance, h, charge)
	if e != nil {
		return none, e
	}
	return Commit{msg, ref, balance, drop, st.Album}, nil
}

// Write applies HideForOwner only to Book.Owner and writes the independent ledger, never a global delete.
type Tx interface {
	LoadMedia(c.Actor, c.Command) (Context, m.Input, error)
	WriteMedia(Commit) error
}

func attachmentChanges(room c.Room, dir p.Directory, v Commit) []c.Change {
	msg := v.Message
	var changes []c.Change
	for viewer := range room.Members {
		if !room.CanSee(viewer, msg.Seq) || !dir.Live(viewer) || v.Reference.Hidden[viewer] || dir.Blocked(msg.Author, viewer) {
			continue
		}
		changes = append(changes, c.Change{Kind: "attachment.committed", Subject: msg.ID, Room: msg.Room, Revision: msg.Version, Scope: "viewer", Audience: viewer})
	}
	sort.Slice(changes, func(i, j int) bool {
		a, b := changes[i].Audience, changes[j].Audience
		if a.ID != b.ID {
			return a.ID < b.ID
		}
		return a.Generation < b.Generation
	})
	return changes
}

func Publish(db c.Atom, t d.Ticket, cmd c.Command) (c.Receipt, error) {
	if cmd.Kind != "publishAttachment" {
		return c.Receipt{}, c.Invalid
	}
	return c.CommitOnce(db, t, cmd, func(raw c.Transaction, a c.Actor) (c.Receipt, []c.Change, error) {
		fail := c.Receipt{}
		tx, ok := raw.(Tx)
		if !ok {
			return fail, nil, c.Unavailable
		}
		st, in, e := tx.LoadMedia(a, cmd)
		if e != nil || in.ClientID != cmd.ID || st.Room.ID != cmd.Resource || st.Event == "" {
			return fail, nil, c.Stale
		}
		v, e := CommitAttachment(a, st, in)
		if e != nil {
			return fail, nil, e
		}
		room, e := roomFor(a, st, in.Kind)
		if e != nil {
			return fail, nil, e
		}
		if room.Kind == c.Direct && st.Restarted {
			// CommitAttachment already validated this route in the locked snapshot.
			room = st.Route.Room
		}
		changes := attachmentChanges(room, st.Directory, v)
		if len(changes) == 0 {
			return fail, nil, c.Denied
		}
		if e = tx.WriteMedia(v); e != nil {
			return fail, nil, e
		}
		msg := v.Message
		changes = append(changes, c.Change{Kind: "quota.changed", Subject: v.Reference.ID, Revision: v.Book.Version, Scope: "self", Audience: a.Key()})
		for _, id := range v.HideForOwner {
			changes = append(changes, c.Change{Kind: "reference.revoked", Subject: id, Revision: v.Book.Version, Scope: "self", Audience: a.Key()})
		}
		return c.Receipt{EventID: st.Event, Subject: msg.ID, Seq: msg.Seq, Revision: msg.Version}, changes, nil
	})
}

// @F1d F1c H2b
type Row struct {
	Message   m.Message
	Reference s.Ref
	Link      bool
}
type Entry struct {
	Item      m.View
	Reference string
}

// Link previews are sealed metadata. Never fetch a URL or download a file while listing.
func Library(a c.Actor, dir p.Directory, room c.Room, category string, rows []Row, before uint64, limit int) ([]Entry, error) {
	if room.Check(a) != nil || !dir.Live(a.Key()) || limit < 1 || limit > 100 {
		return nil, c.Denied
	}
	switch category {
	case "visual", "file", "link", "voice":
	default:
		return nil, c.Invalid
	}
	var out []Entry
	for _, row := range rows {
		x := row.Message
		if !x.Live(a, room) || before != 0 && x.Seq >= before {
			continue
		}
		ref := row.Reference
		rid := ""
		if category == "link" {
			if !row.Link || x.Kind != "text" {
				continue
			}
		} else {
			if category == "visual" && x.Kind != "video" && x.Kind != "image" || category != "visual" && x.Kind != category {
				continue
			}
			if ref.Revoked || ref.Hidden[a.Key()] || ref.ID == "" || ref.ID != x.Media.Grant || ref.Room != room.ID || ref.Message != x.ID || ref.Seq != x.Seq || ref.Object != x.Media.Object || !ref.Expires.IsZero() && !ref.Expires.After(a.At) {
				continue
			}
			rid = ref.ID
		}
		v, e := m.Project(a, dir, room, x, nil)
		if e != nil {
			return nil, e
		}
		out = append(out, Entry{v, rid})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Item.Seq > out[j].Item.Seq })
	return out[:min(limit, len(out))], nil
}
