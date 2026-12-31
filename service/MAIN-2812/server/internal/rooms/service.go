package rooms

import (
	"errors"
	"time"
	"ultratel.local/chat/internal/calls"
	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/groups"
	p "ultratel.local/chat/internal/profile"
)

// @K2a K2b K2c K2d
var Full = errors.New("room is full")

func Limit(mode string) int {
	switch mode {
	case "audio":
		return 20
	case "video":
		return 10
	}
	return 0
}
func validSnapshot(x *calls.Call) bool {
	return x != nil && x.Live() && len(x.Legs) > 0 && len(x.Legs) <= Limit(x.Mode) &&
		x.Invites != nil && x.Audience != nil && x.Removed != nil && x.Joined != nil && x.Declined != nil
}
func member(x calls.Call, a c.Actor, g groups.Group) bool {
	return validSnapshot(&x) && a.Authorize() == nil && x.Group && x.Room == g.ID && !x.Removed[a.Key()] && g.Room("call", a.At).Check(a) == nil
}
func can(x calls.Call, a c.Actor, g groups.Group) bool { return member(x, a, g) && x.Own(a) }

// @K2a K2d K1b
func selectPeople(x *calls.Call, a c.Actor, g groups.Group, d p.Directory, ids []c.Key) error {
	if !can(*x, a, g) || !d.Live(a.Key()) || len(ids) > 500 {
		return c.Denied
	}
	seen := map[c.Key]bool{}
	pending := map[c.Key]calls.Invitation{}
	for _, k := range ids {
		_, in := g.Members[k]
		_, seated := x.Legs[k]
		if !in || seen[k] || !k.Valid() || seated || x.Removed[k] {
			return c.Invalid
		}
		seen[k] = true
		// Do not expose private block preferences to the inviter.
		if d.ResolvePolicy(k, a.Key(), p.Call) {
			pending[k] = calls.Invitation{From: a.Key(), Until: a.At.Add(45 * time.Second)}
		}
	}
	for k, v := range pending {
		x.Invites[k] = v
		x.Audience[k] = true
	}
	return nil
}
func Open(a c.Actor, g groups.Group, d p.Directory, id, mode string, invite []c.Key) (calls.Call, error) {
	if !g.Can(a.Key(), "call", c.Key{}, a.At) {
		return calls.Call{}, c.Denied
	}
	x, e := calls.New(a, g.Room("call", a.At), id, mode)
	if e != nil {
		return calls.Call{}, e
	}
	if e = selectPeople(&x, a, g, d, invite); e != nil {
		return calls.Call{}, e
	}
	return x, nil
}
func Invite(x *calls.Call, a c.Actor, g groups.Group, d p.Directory, v uint64, invite []c.Key) error {
	if !validSnapshot(x) || len(invite) == 0 {
		return c.Invalid
	}
	next := x.Copy()
	if e := next.Advance(v); e != nil {
		return e
	}
	if e := selectPeople(&next, a, g, d, invite); e != nil {
		return e
	}
	*x = next
	return nil
}

// @K2a K1b H4a
// The same transaction must lock the room revision and the account busy index.
func JoinRoom(x *calls.Call, a c.Actor, g groups.Group, d p.Directory, v uint64) error {
	if x == nil || !member(*x, a, g) || !d.Live(a.Key()) {
		return c.Denied
	}
	if _, ok := x.Legs[a.Key()]; ok || x.Revision != v {
		return c.Stale
	}
	if len(x.Legs) >= Limit(x.Mode) {
		return Full
	}
	if e := x.Advance(v); e != nil {
		return e
	}
	x.Seat(a)
	return nil
}

// @K2b K2d
func Rank(x calls.Call, g groups.Group, k c.Key) int {
	m, ok := g.Members[k]
	if !ok {
		return 0
	}
	if m.Role == c.Owner {
		return 4
	}
	if m.Role == c.Deputy {
		return 3
	}
	if k == x.Host {
		return 2
	}
	return 1
}

// @K2b H4c K1g
func Moderate(x *calls.Call, a c.Actor, g groups.Group, v uint64, action string, target c.Key) error {
	if x == nil {
		return c.Invalid
	}
	rank := Rank(*x, g, a.Key())
	if !can(*x, a, g) || rank < 2 {
		return c.Denied
	}
	leg, ok := x.Legs[target]
	lower := Rank(*x, g, target)
	switch action {
	case "end":
		if target.Valid() {
			return c.Invalid
		}
	case "mute", "requestMic", "remove":
		if !ok || lower == 0 || rank <= lower {
			return c.Denied
		}
	default:
		return c.Invalid
	}
	if e := x.Advance(v); e != nil {
		return e
	}
	switch action {
	case "mute":
		leg.Mic = false
		leg.Epoch = x.Revision
		x.Legs[target] = leg
	case "remove":
		x.Removed[target] = true
		delete(x.Invites, target)
		x.Depart(target, a.At)
	case "end":
		x.End(a.At, "completed")
	case "requestMic": /* targeted notification only */
	}
	return nil
}
func Reconcile(x *calls.Call, g groups.Group, at time.Time) error {
	if !validSnapshot(x) || !x.Group || x.Room != g.ID || at.IsZero() {
		return c.Invalid
	}
	room := g.Room("call", at)
	next := x.Copy()
	changed := false
	for k := range x.Legs {
		if _, ok := room.Seat(k); !ok {
			changed = true
			next.Removed[k] = true
			next.Depart(k, at)
		}
	}
	for k, v := range x.Invites {
		_, a := room.Seat(k)
		_, b := room.Seat(v.From)
		if !a || !b {
			changed = true
			delete(next.Invites, k)
		}
	}
	if changed {
		rev, e := c.Next(x.Revision)
		if e != nil {
			return e
		}
		next.Revision = rev
		*x = next
	}
	return nil
}

// @K2c H4a
// Only select already-authorized video sources, never a publish permission.
func Tracks(x calls.Call, a c.Actor, g groups.Group, v uint64, visible []c.Key) ([]c.Key, error) {
	if !can(x, a, g) || x.Revision != v || len(visible) > 10 || x.Mode != "video" {
		return nil, c.Denied
	}
	room := g.Room("call", a.At)
	out := []c.Key{}
	seen := map[c.Key]bool{}
	for _, k := range visible {
		leg, exists := x.Legs[k]
		_, seated := room.Seat(k)
		if !exists || !seated || seen[k] {
			return nil, c.Invalid
		}
		seen[k] = true
		link := leg.Link
		if k == a.Key() || x.Removed[k] || !leg.Camera || !leg.Connected || leg.Recovering ||
			!leg.Lost.IsZero() || !a.At.Before(leg.Lease) || link.Room != x.Room || link.Call != x.ID ||
			link.Who != k || link.Device == "" || link.Session == "" || link.Seat == 0 ||
			link.Seat > leg.Epoch || leg.Epoch > x.Revision {
			continue
		}
		out = append(out, k)
	}
	return out, nil
}

// @K2d K1c H4c
func ChangeMode(x *calls.Call, a c.Actor, g groups.Group, v uint64, mode string) error {
	if x == nil || !can(*x, a, g) || Rank(*x, g, a.Key()) < 2 {
		return c.Denied
	}
	if Limit(mode) == 0 || mode == x.Mode {
		return c.Invalid
	}
	if len(x.Legs) > Limit(mode) {
		return Full
	}
	if e := x.Advance(v); e != nil {
		return e
	}
	x.Mode = mode
	for k, l := range x.Legs {
		l.Camera = false
		l.Epoch = x.Revision
		x.Legs[k] = l
	}
	return nil
}

// @K2d K2a K1g H4c
// Expansion closes the private timeline. The peer must join the new room explicitly.
func Expand(x *calls.Call, a c.Actor, g groups.Group, d p.Directory, v uint64, id string, invite []c.Key) (calls.Call, error) {
	if !validSnapshot(x) || x.Group || !x.Own(a) || len(x.Legs) != 2 || id == x.ID || g.ID == x.Room || len(invite) == 0 {
		return calls.Call{}, c.Denied
	}
	peer := x.Host
	if peer == a.Key() {
		peer = x.Peer
	}
	if _, ok := g.Members[peer]; !ok {
		return calls.Call{}, c.Denied
	}
	ids := []c.Key{peer}
	for _, k := range invite {
		if k != peer {
			ids = append(ids, k)
		}
	}
	if len(ids) < 2 {
		return calls.Call{}, c.Invalid
	}
	next, e := Open(a, g, d, id, x.Mode, ids)
	if e != nil {
		return calls.Call{}, e
	}
	if e = x.Advance(v); e != nil {
		return calls.Call{}, e
	}
	x.End(a.At, "completed")
	return next, nil
}
