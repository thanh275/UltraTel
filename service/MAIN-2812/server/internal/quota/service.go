package quota

import (
	"errors"
	"maps"
	"math"
	"sort"
	"time"
	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
	r "ultratel.local/chat/internal/retention"
	s "ultratel.local/chat/internal/storage"
)

// @F2a F2c
type Policy struct {
	Revision uint64
	Default  int64
	Override map[c.Key]int64
	TTL      map[string]r.Period
}

func (p Policy) Limit(k c.Key) (int64, error) {
	if !k.Valid() || p.Revision == 0 || p.Default < 0 {
		return 0, c.Invalid
	}
	n, ok := p.Override[k]
	if !ok {
		n = p.Default
	}
	if n < 0 {
		return 0, c.Invalid
	}
	return n, nil
}

// Only a trusted admin transaction supplies the authorized revision and complete replacement.
func Replace(old Policy, expected uint64, next Policy, at time.Time, authorized bool) (Policy, error) {
	if !authorized || old.Revision != expected || at.IsZero() || next.Default < 0 || len(next.TTL) != 6 {
		return old, c.Denied
	}
	n, e := c.Next(expected)
	if e != nil {
		return old, e
	}
	for k, v := range next.Override {
		if !k.Valid() || v < 0 {
			return old, c.Invalid
		}
	}
	for _, kind := range []string{"message", "image", "video", "file", "voice", "call"} {
		if _, e := next.TTL[kind].End(at); e != nil {
			return old, e
		}
	}
	next.Revision = n
	next.TTL = maps.Clone(next.TTL)
	next.Override = maps.Clone(next.Override)
	return next, nil
}
func (p Policy) Expiry(kind string, room string, seq uint64, at time.Time, chat r.Policy) (time.Time, error) {
	if p.Revision == 0 {
		return time.Time{}, c.Invalid
	}
	switch kind {
	case "text", "contact", "location", "poll", "emoji", "link":
		kind = "message"
	}
	period, ok := p.TTL[kind]
	if !ok {
		return time.Time{}, c.Invalid
	}
	if kind == "call" {
		return period.End(at)
	}
	return chat.Expiry(room, seq, at, period)
}

// @F2b F2c
var Insufficient = errors.New("review saved items")

type Charge struct {
	Owner             c.Key
	Object, Ref, Kind string
	Bytes             int64
	Sent              time.Time
	Saved             bool
}
type Hold struct {
	Owner            c.Key
	ID, Object, Kind string
	Bytes            int64
	Until            time.Time
}
type Book struct {
	Owner   c.Key
	Version uint64
	Charges []Charge
	Holds   map[string]Hold
}
type Usage struct {
	Limit, Used, Held int64
	Revision          uint64
}
type bucket struct {
	first     Charge
	protected bool
	refs      []string
}

func allowed(kind string) bool {
	switch kind {
	case "image", "video", "voice", "file":
		return true
	}
	return false
}
func sum(total, n int64) (int64, error) {
	if n <= 0 || n > math.MaxInt64-total {
		return 0, c.Invalid
	}
	return total + n, nil
}
func (b Book) count(p Policy, at time.Time, skip string) (Usage, map[string]*bucket, error) {
	lim, e := p.Limit(b.Owner)
	if e != nil || at.IsZero() || b.Version == 0 {
		return Usage{}, nil, c.Invalid
	}
	out := Usage{Limit: lim, Revision: b.Version}
	objects := map[string]*bucket{}
	refs := map[string]bool{}
	var total int64
	for _, x := range b.Charges {
		if x.Owner != b.Owner || x.Ref == "" || refs[x.Ref] || x.Object == "" || x.Sent.IsZero() || x.Sent.After(at) || x.Kind == "" {
			return Usage{}, nil, c.Invalid
		}
		refs[x.Ref] = true
		g := objects[x.Object]
		if g == nil {
			total, e = sum(total, x.Bytes)
			if e != nil {
				return Usage{}, nil, e
			}
			g = &bucket{first: x}
			objects[x.Object] = g
		} else if g.first.Bytes != x.Bytes || g.first.Kind != x.Kind {
			return Usage{}, nil, c.Stale
		}
		if x.Sent.Before(g.first.Sent) || x.Sent.Equal(g.first.Sent) && x.Ref < g.first.Ref {
			g.first = x
		}
		g.protected = g.protected || x.Saved || !allowed(x.Kind)
		g.refs = append(g.refs, x.Ref)
	}
	out.Used = total
	pending := map[string]bool{}
	for id, v := range b.Holds {
		if id != v.ID || id == "" || v.Owner != b.Owner || v.Object == "" || v.Until.IsZero() || !allowed(v.Kind) || v.Bytes < 1 || v.Bytes > s.MaxFile {
			return Usage{}, nil, c.Invalid
		}
		if id == skip || !v.Until.After(at) {
			continue
		}
		if pending[v.Object] {
			return Usage{}, nil, c.Stale
		}
		pending[v.Object] = true
		if g := objects[v.Object]; g != nil {
			if g.first.Bytes != v.Bytes || g.first.Kind != v.Kind {
				return Usage{}, nil, c.Stale
			}
			g.protected = true
			continue
		}
		total, e = sum(total, v.Bytes)
		if e != nil {
			return Usage{}, nil, e
		}
	}
	out.Held = total - out.Used
	return out, objects, nil
}
func (b Book) Usage(a c.Actor, p Policy) (Usage, error) {
	if a.Authorize() != nil || a.Key() != b.Owner {
		return Usage{}, c.Denied
	}
	u, _, e := b.count(p, a.At, "")
	return u, e
}
func (b Book) selectOldest(p Policy, h Hold, at time.Time) ([]string, error) {
	if h.ID == "" || h.Object == "" || h.Owner != b.Owner || h.Bytes < 1 || h.Bytes > s.MaxFile || !allowed(h.Kind) || !h.Until.After(at) {
		return nil, c.Invalid
	}
	u, objects, e := b.count(p, at, h.ID)
	if e != nil {
		return nil, e
	}
	for id, v := range b.Holds {
		if id != h.ID && v.Until.After(at) && v.Object == h.Object {
			return nil, c.Stale
		}
	}
	if prev := objects[h.Object]; prev != nil {
		if prev.first.Bytes != h.Bytes || prev.first.Kind != h.Kind {
			return nil, c.Stale
		}
		return nil, nil
	}
	if h.Bytes > u.Limit || u.Held > u.Limit-h.Bytes {
		return nil, Insufficient
	}
	need := u.Used - (u.Limit - h.Bytes - u.Held)
	if need <= 0 {
		return nil, nil
	}
	// Do not purge extra data for someone else's unfinished upload. Serialize pressure.
	if u.Held != 0 {
		return nil, c.Stale
	}
	var list []*bucket
	for _, g := range objects {
		if !g.protected {
			list = append(list, g)
		}
	}
	sort.Slice(list, func(i, j int) bool {
		a, b := list[i].first, list[j].first
		if a.Sent.Equal(b.Sent) {
			return a.Ref < b.Ref
		}
		return a.Sent.Before(b.Sent)
	})
	var drop []string
	for _, x := range list {
		sort.Strings(x.refs)
		drop = append(drop, x.refs...)
		need -= x.first.Bytes
		if need <= 0 {
			return drop, nil
		}
	}
	return nil, Insufficient
}

// ReservationUnit locks the owner and allocates the hold ID, deadline and event
// on the server. WriteReservation must CAS the book in the same transaction.
type ReservationUnit interface {
	PrepareHold(c.Actor, c.Command, string, int64) (Policy, Book, Hold, string, error)
	WriteReservation(c.Actor, uint64, Book) error
	ReadHold(c.Actor, string) (Hold, error)
}

func ReserveOnce(store c.Atom, t devices.Ticket, cmd c.Command, kind string, size int64) (c.Receipt, error) {
	if cmd.Kind != "reserveSpace" || cmd.Resource == "" || !allowed(kind) || size < 1 || size > s.MaxFile {
		return c.Receipt{}, c.Invalid
	}
	return c.CommitOnce(store, t, cmd, func(raw c.Transaction, a c.Actor) (c.Receipt, []c.Change, error) {
		unit, ok := raw.(ReservationUnit)
		if !ok {
			return c.Receipt{}, nil, c.Unavailable
		}
		p, b, h, event, e := unit.PrepareHold(a, cmd, kind, size)
		if e != nil {
			return c.Receipt{}, nil, e
		}
		if b.Owner != a.Key() || h.Owner != a.Key() {
			return c.Receipt{}, nil, c.Denied
		}
		if h.ID == "" || h.Object != cmd.Resource || h.Kind != kind || h.Bytes != size || !h.Until.After(a.At) || event == "" {
			return c.Receipt{}, nil, c.Invalid
		}
		if _, exists := b.Holds[h.ID]; exists {
			return c.Receipt{}, nil, c.Stale
		}
		next, e := ReserveSpace(a, p, b, h)
		if e != nil {
			return c.Receipt{}, nil, e
		}
		if e := unit.WriteReservation(a, b.Version, next); e != nil {
			return c.Receipt{}, nil, e
		}
		return c.Receipt{Subject: h.ID, Revision: next.Version, EventID: event}, []c.Change{{
			Kind: "quota.reserved", Subject: h.ID, Scope: "self", Audience: a.Key(), Revision: next.Version,
		}}, nil
	})
}

// Store must serialize by owner. No logical deletion at reservation time.
func ReserveSpace(a c.Actor, p Policy, b Book, h Hold) (Book, error) {
	if a.Authorize() != nil || a.Key() != b.Owner || h.Owner != b.Owner {
		return b, c.Denied
	}
	if prev, ok := b.Holds[h.ID]; ok {
		if prev == h && prev.Until.After(a.At) {
			return b, nil
		}
		return b, c.Stale
	}
	if _, e := b.selectOldest(p, h, a.At); e != nil {
		return b, e
	}
	next, e := c.Next(b.Version)
	if e != nil {
		return b, e
	}
	b.Holds = maps.Clone(b.Holds)
	if b.Holds == nil {
		b.Holds = map[string]Hold{}
	}
	b.Holds[h.ID] = h
	b.Version = next
	return b, nil
}
func Release(b Book, h Hold) (Book, error) {
	if old, ok := b.Holds[h.ID]; !ok || old != h || h.Owner != b.Owner {
		return b, c.Stale
	}
	n, e := c.Next(b.Version)
	if e != nil {
		return b, e
	}
	b.Holds = maps.Clone(b.Holds)
	delete(b.Holds, h.ID)
	b.Version = n
	return b, nil
}
func Settle(a c.Actor, p Policy, b Book, h Hold, x Charge) (Book, []string, error) {
	if a.Authorize() != nil || b.Owner != a.Key() || b.Holds[h.ID] != h || x.Owner != b.Owner || x.Kind != h.Kind || x.Object != h.Object || x.Bytes != h.Bytes || x.Ref == "" || !x.Sent.Equal(a.At) {
		return b, nil, c.Denied
	}
	drop, e := b.selectOldest(p, h, a.At)
	if e != nil {
		return b, nil, e
	}
	next, e := Release(b, h)
	if e != nil {
		return b, nil, e
	}
	skip := map[string]bool{}
	for _, id := range drop {
		skip[id] = true
	}
	next.Charges = nil
	for _, row := range b.Charges {
		if row.Ref == x.Ref {
			return b, nil, c.Stale
		}
		if !skip[row.Ref] {
			next.Charges = append(next.Charges, row)
		}
	}
	next.Charges = append(next.Charges, x)
	if _, _, e := next.count(p, a.At, ""); e != nil {
		return b, nil, e
	}
	return next, drop, nil
}
