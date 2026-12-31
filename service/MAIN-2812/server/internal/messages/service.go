package messages

import (
	"maps"
	"sort"
	"time"
	c "ultratel.local/chat/internal/chatcore"
	p "ultratel.local/chat/internal/profile"
)

type Top struct {
	Kind, Title, Avatar string
	Online              *bool
	Last                *time.Time
	Count               int
	CanCall             bool
}

func Header(a c.Actor, d p.Directory, r c.Room, groupTitle, groupAvatar string) (Top, error) {
	if r.Check(a) != nil || !d.Live(a.Key()) {
		return Top{}, c.Denied
	}
	v := Top{Kind: r.Kind}
	switch r.Kind {
	case c.Direct:
		other, ok := r.Peer(a.Key())
		if !ok {
			return Top{}, c.Denied
		}
		x, e := d.Project(a, other)
		if e == nil {
			v.Title = x.Name
			v.Avatar = x.Avatar
			v.Online = x.Online
			v.Last = x.Last
			v.CanCall = d.ResolvePolicy(other, a.Key(), p.Call)
		}
	case c.Group:
		v.Title = groupTitle
		v.Avatar = groupAvatar
		for k := range r.Members {
			if _, ok := r.Seat(k); ok {
				v.Count++
			}
		}
		v.CanCall = true
	case c.Saved:
		v.Title = "saved"
	case c.Official:
		v.Title = "UltraTel"
	}
	return v, nil
}

type Reference struct{ Object, Grant string }
type Quote struct {
	Source  string
	Version uint64
	Excerpt c.Sealed
}
type Message struct {
	ID, ClientID, Room, Kind           string
	Author                             c.Key
	Seq, Version, Policy, ContentSince uint64
	Sent, Edited, Expires              time.Time
	Body                               c.Sealed
	Media                              Reference
	Quote                              Quote
	Attribution                        c.Key
	Removed, Expired, SharedPin        bool
	Hidden, PersonalPins               map[c.Key]bool
	Reactions                          map[c.Key]string
	Receipts                           map[c.Key]string
}

func (m Message) Gone(at time.Time) bool {
	return at.IsZero() || m.Expired || !m.Expires.IsZero() && !at.Before(m.Expires)
}
func (m Message) Access(a c.Actor, r c.Room) bool {
	return r.Check(a) == nil && r.ID == m.Room && m.ID != "" && m.Version != 0 && !m.Sent.IsZero() && r.CanSee(a.Key(), m.Seq) && !m.Gone(a.At)
}
func (m Message) Live(a c.Actor, r c.Room) bool {
	return m.Access(a, r) && !m.Removed && !m.Hidden[a.Key()]
}
func (m Message) CanRemoveForAll(a c.Actor, r c.Room) bool {
	if r.Kind != c.Group || !m.Live(a, r) {
		return false
	}
	who := a.Key()
	role := r.Members[who].Role
	author, known := r.Members[m.Author]
	return m.Author == who || role == c.Owner || role == c.Deputy && known && author.Role == c.Member
}
func media(kind string) bool {
	return kind == "image" || kind == "video" || kind == "voice" || kind == "file"
}
func sendable(a c.Actor, d p.Directory, r c.Room) bool {
	if r.Check(a) != nil || !d.Live(a.Key()) || !r.Members[a.Key()].MaySend {
		return false
	}
	switch r.Kind {
	case c.Saved, c.Group:
		return true
	case c.Direct:
		peer, ok := r.Peer(a.Key())
		return ok && d.ResolvePolicy(peer, a.Key(), p.Message)
	}
	return false
}

type Input struct {
	ClientID, Kind string
	Body           c.Sealed
	Media          Reference
	Quote          Quote
	RoomVersion    uint64
}

// Allocation is reserved by the transaction after replay lookup, never the phone.
type Allocation struct {
	ID          string
	Seq, Policy uint64
	Expires     time.Time
}

func ApplyMessage(a c.Actor, d p.Directory, r c.Room, in Input, alloc Allocation, original *Message) (Message, error) {
	if !sendable(a, d, r) {
		return Message{}, c.Denied
	}
	if in.RoomVersion != r.Version {
		return Message{}, c.Stale
	}
	if in.ClientID == "" || alloc.ID == "" || alloc.Seq == 0 || !r.CanSee(a.Key(), alloc.Seq) || !in.Body.Bound(a.Key(), r.ID, "message") || !alloc.Expires.IsZero() && !alloc.Expires.After(a.At) {
		return Message{}, c.Invalid
	}
	switch in.Kind {
	case "text", "image", "video", "voice", "file", "contact", "location":
	case "poll":
		if r.Kind != c.Group {
			return Message{}, c.Denied
		}
	default:
		return Message{}, c.Invalid
	}
	if media(in.Kind) {
		if in.Media.Object == "" || in.Media.Grant == "" {
			return Message{}, c.Invalid
		}
	} else if in.Media != (Reference{}) {
		return Message{}, c.Invalid
	}
	if in.Quote != (Quote{}) {
		q := in.Quote
		if original == nil || !original.Live(a, r) || original.ID != q.Source || original.Seq >= alloc.Seq || original.Version != q.Version || !q.Excerpt.Bound(a.Key(), r.ID, "quote") {
			return Message{}, c.Denied
		}
	}
	return Message{ID: alloc.ID, ClientID: in.ClientID, Room: r.ID, Kind: in.Kind, Author: a.Key(), Seq: alloc.Seq, Version: 1, ContentSince: 1, Policy: alloc.Policy, Sent: a.At, Expires: alloc.Expires, Body: in.Body, Media: in.Media, Quote: in.Quote}, nil
}
func editBegin(a c.Actor, r c.Room, m Message, expected uint64) (Message, error) {
	if r.Kind == c.Official || !m.Live(a, r) {
		return m, c.Denied
	}
	if expected != m.Version {
		return m, c.Stale
	}
	v, e := c.Next(expected)
	if e != nil {
		return m, e
	}
	m.Version = v
	return m, nil
}
func Edit(a c.Actor, d p.Directory, r c.Room, m Message, version uint64, payload c.Sealed) (Message, error) {
	if !sendable(a, d, r) || a.Key() != m.Author || a.At.Before(m.Sent) || !a.At.Before(m.Sent.Add(24*time.Hour)) || !(m.Kind == "text" || media(m.Kind)) {
		return m, c.Denied
	}
	if payload.Ref == m.Body.Ref || !payload.Bound(a.Key(), r.ID, "message") || payload.Version <= m.Body.Version {
		return m, c.Invalid
	}
	out, e := editBegin(a, r, m, version)
	if e != nil {
		return m, e
	}
	out.ContentSince = out.Version
	out.Body = payload
	out.Edited = a.At
	return out, nil
}
func Acknowledge(a c.Actor, d p.Directory, r c.Room, m Message, version uint64, status string, preview bool) (Message, error) {
	k := a.Key()
	if !m.Live(a, r) || preview || k == m.Author || status != "delivered" && status != "read" || status == "read" && !d.ResolvePolicy(k, m.Author, p.Read) {
		return m, c.Denied
	}
	if r.Kind == c.Official || d.Blocked(k, m.Author) || m.Hidden[m.Author] || !r.CanSee(m.Author, m.Seq) {
		return m, c.Denied
	}
	if version != m.Version {
		return m, c.Stale
	}
	if m.Receipts[k] == "read" || m.Receipts[k] == status {
		return m, nil
	}
	out, e := editBegin(a, r, m, version)
	if e != nil {
		return m, e
	}
	out.Receipts = maps.Clone(m.Receipts)
	if out.Receipts == nil {
		out.Receipts = map[c.Key]string{}
	}
	out.Receipts[k] = status
	return out, nil
}
func Interact(a c.Actor, d p.Directory, r c.Room, m Message, version uint64, action, value, scope string) (Message, error) {
	out, e := editBegin(a, r, m, version)
	if e != nil {
		return m, e
	}
	k := a.Key()
	switch action {
	case "react":
		if !sendable(a, d, r) {
			return m, c.Denied
		}
		out.Reactions = maps.Clone(m.Reactions)
		if value == "" || out.Reactions[k] == value {
			delete(out.Reactions, k)
		} else {
			if out.Reactions == nil {
				out.Reactions = map[c.Key]string{}
			}
			out.Reactions[k] = value
		}
	case "pin", "unpin":
		on := action == "pin"
		if r.Kind == c.Group {
			role := r.Members[k].Role
			if role != c.Owner && role != c.Deputy || scope != "all" {
				return m, c.Denied
			}
		}
		switch scope {
		case "self":
			out.PersonalPins = maps.Clone(m.PersonalPins)
			if out.PersonalPins == nil {
				out.PersonalPins = map[c.Key]bool{}
			}
			if on {
				out.PersonalPins[k] = true
			} else {
				delete(out.PersonalPins, k)
			}
		case "all":
			if r.Kind == c.Saved || !sendable(a, d, r) {
				return m, c.Denied
			}
			out.SharedPin = on
		default:
			return m, c.Invalid
		}
	default:
		return m, c.Invalid
	}
	return out, nil
}
func CopyTo(a c.Actor, d p.Directory, from, to c.Room, src Message, version uint64, in Input, alloc Allocation, showAuthor bool) (Message, error) {
	if !src.Live(a, from) || src.Version != version || src.ID == alloc.ID || src.Kind != in.Kind || in.Body.Ref == src.Body.Ref || in.Quote != (Quote{}) {
		return Message{}, c.Denied
	}
	if media(src.Kind) && (in.Media.Object != src.Media.Object || in.Media.Grant == src.Media.Grant) {
		return Message{}, c.Invalid
	}
	out, e := ApplyMessage(a, d, to, in, alloc, nil)
	if e != nil {
		return Message{}, e
	}
	if showAuthor {
		out.Attribution = src.Author
	}
	return out, nil
}

// Return only viewer-specific state. Never serialize Message itself.
type View struct {
	ID, Room, Kind, Body, QuoteSource, Excerpt, Status string
	Seq, Version                                       uint64
	Sent, Expires                                      time.Time
	Edited, Pinned, CanRemoveForAll                    bool
	Author, Attribution                                c.Key
	Readers                                            []c.Key
	Reactions                                          map[c.Key]string
}

func Project(a c.Actor, d p.Directory, r c.Room, m Message, source *Message) (View, error) {
	if !d.Live(a.Key()) || !m.Access(a, r) {
		return View{}, c.Denied
	}
	v := View{ID: m.ID, Room: m.Room, Seq: m.Seq, Version: m.Version, Sent: m.Sent, Expires: m.Expires}
	if !m.Live(a, r) {
		v.Kind = "removed"
		return v, nil
	}
	v.Kind = m.Kind
	v.Author = m.Author
	v.Attribution = m.Attribution
	v.Body = m.Body.Ref
	v.Edited = !m.Edited.IsZero()
	v.Pinned = m.SharedPin || m.PersonalPins[a.Key()]
	v.CanRemoveForAll = m.CanRemoveForAll(a, r)
	v.Reactions = map[c.Key]string{}
	for k, s := range m.Reactions {
		if s != "" && !d.Blocked(k, a.Key()) && r.CanSee(k, m.Seq) && !m.Hidden[k] {
			v.Reactions[k] = s
		}
	}
	if m.Quote.Source != "" && source != nil && source.ID == m.Quote.Source && source.ID != m.ID &&
		source.Seq < m.Seq && source.Live(a, r) && source.ContentSince > 0 &&
		source.ContentSince <= m.Quote.Version && m.Quote.Version <= source.Version &&
		m.Quote.Excerpt.Bound(m.Author, r.ID, "quote") {
		v.QuoteSource = source.ID
		v.Excerpt = m.Quote.Excerpt.Ref
	}
	if m.Author == a.Key() {
		v.Status = "accepted"
	}
	for k, receipt := range m.Receipts {
		if !r.CanSee(k, m.Seq) || m.Hidden[k] || k == a.Key() || k == m.Author || d.Blocked(k, a.Key()) {
			continue
		}
		if receipt != "read" && receipt != "delivered" {
			continue
		}
		if v.Status == "accepted" {
			v.Status = "delivered"
		}
		if receipt == "read" && d.ResolvePolicy(k, a.Key(), p.Read) && (r.Kind == c.Group || m.Author == a.Key()) {
			v.Readers = append(v.Readers, k)
			if m.Author == a.Key() {
				v.Status = "read"
			}
		}
	}
	sort.Slice(v.Readers, func(i, j int) bool { return v.Readers[i].ID < v.Readers[j].ID })
	return v, nil
}
