package groups

import (
	"maps"
	"sort"
	"time"
	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
	m "ultratel.local/chat/internal/messages"
	p "ultratel.local/chat/internal/profile"
	r "ultratel.local/chat/internal/retention"
)

// @G1a G1b G1c G1d
type Member struct {
	Role                              string
	Joined, Appointed, Floor, Cleared uint64
	Muted                             bool
	Until                             time.Time
}
type Pending struct {
	Issuer  c.Key
	Link    string
	Epoch   uint64
	Direct  bool
	Channel string
}
type Group struct {
	ID, Profile, Link                     string
	Version, Epoch, LinkEpoch, Last       uint64
	Members                               map[c.Key]Member
	Banned                                map[c.Key]string
	Pending                               map[c.Key]Pending
	Disabled                              map[string]bool
	Approval, History, AdminsOnly, Closed bool
}
type Event struct {
	Kind    string
	Subject c.Key
	Value   string
	GroupID string
	Seq     uint64
}

type SystemLine struct {
	Kind, Sender string
}

func (g Group) ProjectEvent(a c.Actor, d p.Directory, e Event) (SystemLine, error) {
	if !g.valid() || e.GroupID != g.ID || e.Seq == 0 || e.Seq > g.Last {
		return SystemLine{}, c.Denied
	}
	room := g.Room("text", a.At)
	if room.Check(a) != nil || !room.CanSee(a.Key(), e.Seq) || !d.Live(a.Key()) {
		return SystemLine{}, c.Denied
	}
	switch e.Kind {
	case "created", "joined", "left", "promoted", "avatar", "pin", "timer", "deleted", "transferred":
	default:
		return SystemLine{}, c.Invalid
	}
	line := SystemLine{Kind: "group." + e.Kind}
	if d.Live(e.Subject) && !d.Blocked(a.Key(), e.Subject) {
		if subject, err := d.Project(a, e.Subject); err == nil {
			line.Sender = subject.Name
		}
	}
	return line, nil
}
type Result struct {
	Next   Group
	Events []Event
	Revoke []c.Key
	Rotate bool
	Status string
}

func (g Group) valid() bool {
	if g.Version == 0 || g.ID == "" || g.Link == "" || g.Profile == "" || g.Epoch == 0 || g.LinkEpoch == 0 || g.Last == 0 || g.Closed || len(g.Members) > 500 {
		return false
	}
	owners := 0
	seen := make(map[string]bool, len(g.Members))
	for k, x := range g.Members {
		if !k.Valid() || seen[k.ID] || g.Banned[k] != "" || x.Joined == 0 || x.Joined > g.Last || x.Floor == 0 || x.Floor > x.Joined || x.Cleared > g.Last || x.Role != c.Deputy && x.Appointed != 0 || !x.Muted && !x.Until.IsZero() {
			return false
		}
		seen[k.ID] = true
		switch x.Role {
		case c.Owner:
			owners++
		case c.Deputy:
			if x.Appointed < x.Joined || x.Appointed > g.Last {
				return false
			}
		case c.Member:
		default:
			return false
		}
	}
	return owners == 1
}
func (g Group) clone(seq uint64) (Group, error) {
	n, e := c.Next(g.Version)
	if !g.valid() || e != nil || seq <= g.Last || g.Pending == nil || g.Banned == nil || g.Disabled == nil {
		return Group{}, c.Stale
	}
	g.Version = n
	g.Last = seq
	g.Members = maps.Clone(g.Members)
	g.Pending = maps.Clone(g.Pending)
	g.Banned = maps.Clone(g.Banned)
	g.Disabled = maps.Clone(g.Disabled)
	return g, nil
}
func finish(g Group, changed bool, ev []Event, rev []c.Key, status string) (Result, error) {
	if changed {
		v, e := c.Next(g.Epoch)
		if e != nil {
			return Result{}, e
		}
		g.Epoch = v
	}
	if !g.Closed && !g.valid() || g.Closed && len(g.Members) != 0 {
		return Result{}, c.Stale
	}
	ev = append([]Event(nil), ev...)
	for i := range ev {
		if ev[i].GroupID != "" && ev[i].GroupID != g.ID || ev[i].Seq != 0 && ev[i].Seq != g.Last {
			return Result{}, c.Stale
		}
		ev[i].GroupID = g.ID
		ev[i].Seq = g.Last
	}
	return Result{Next: g, Events: ev, Revoke: rev, Rotate: changed, Status: status}, nil
}

// @G1a G1d
func Create(a c.Actor, id, profile, link string, seq uint64) (Result, error) {
	if a.Authorize() != nil || id == "" || profile == "" || link == "" || seq == 0 {
		return Result{}, c.Denied
	}
	g := Group{ID: id, Profile: profile, Link: link, Version: 1, Epoch: 1, LinkEpoch: 1, Last: seq, Members: map[c.Key]Member{a.Key(): {Role: c.Owner, Joined: seq, Floor: seq}}, Pending: map[c.Key]Pending{}, Banned: map[c.Key]string{}, Disabled: map[string]bool{}}
	return finish(g, false, []Event{{Kind: "created", Subject: a.Key()}}, nil, "created")
}

type Card struct {
	Profile  string
	Count    int
	Approval bool
	Version  uint64
}

func Preview(a c.Actor, g Group, link string) (Card, error) {
	if a.Authorize() != nil || !g.valid() || g.Banned[a.Key()] != "" || link != g.Link {
		return Card{}, c.Denied
	}
	return Card{g.Profile, len(g.Members), g.Approval, g.Version}, nil
}

type Command struct {
	Version                      uint64
	Action, Value, Channel, Link string
	Target                       c.Key
	On, Confirmed                bool
	Duration                     time.Duration
	Resolved                     bool
}

// Directory resolution for contact/username/phone is trusted server evidence, never wire input.
func Join(a c.Actor, d p.Directory, old Group, x Command, seq uint64) (Result, error) {
	if a.Authorize() != nil || !d.Live(a.Key()) || x.Version != old.Version {
		return Result{}, c.Denied
	}
	g, e := old.clone(seq)
	if e != nil {
		return Result{}, e
	}
	who := a.Key()
	target := x.Target
	req := Pending{Issuer: who, Epoch: g.LinkEpoch, Channel: x.Channel}
	review := false
	switch x.Channel {
	case "link", "qr", "share":
		target = who
		if x.Link != g.Link {
			return Result{}, c.Denied
		}
		req.Link = x.Link
	case "contact", "username", "phone":
		if !x.Resolved || !old.Can(who, "invite", target, a.At) || !d.ResolvePolicy(target, who, p.Invite) {
			return Result{}, c.Denied
		}
		req.Direct = true
	case "approve", "reject":
		review = true
		if !old.Can(who, "approve", target, a.At) {
			return Result{}, c.Denied
		}
		var ok bool
		req, ok = g.Pending[target]
		if !ok {
			return Result{}, c.Stale
		}
		if x.Channel == "reject" {
			delete(g.Pending, target)
			return finish(g, false, nil, nil, "rejected")
		}
		if req.Direct {
			if !d.Live(req.Issuer) || !old.Can(req.Issuer, "invite", target, a.At) || !d.ResolvePolicy(target, req.Issuer, p.Invite) {
				return Result{}, c.Denied
			}
		} else if req.Link != g.Link || req.Epoch != g.LinkEpoch || req.Issuer != target {
			return Result{}, c.Stale
		}
	default:
		return Result{}, c.Invalid
	}
	if !d.Live(target) || g.Banned[target] != "" || len(g.Members) >= 500 || g.Members[target].Role != "" {
		return Result{}, c.Denied
	}
	for k := range g.Members {
		if k.ID == target.ID {
			return Result{}, c.Denied
		}
	}
	if !review && g.Approval {
		if _, ok := g.Pending[target]; ok {
			return Result{}, c.Stale
		}
		g.Pending[target] = req
		return finish(g, false, nil, nil, "pending")
	}
	delete(g.Pending, target)
	floor := seq
	if g.History {
		floor = 1
	}
	g.Members[target] = Member{Role: c.Member, Joined: seq, Floor: floor}
	return finish(g, true, []Event{{Kind: "joined", Subject: target}}, nil, "joined")
}

// @G1b G1d
func content(s string) bool {
	switch s {
	case "text", "image", "video", "file", "voice", "link", "emoji", "poll", "call", "invite":
		return true
	}
	return false
}
func (g Group) Can(k c.Key, act string, target c.Key, at time.Time) bool {
	if !g.valid() || at.IsZero() {
		return false
	}
	v, ok := g.Members[k]
	if !ok {
		return false
	}
	owner := v.Role == c.Owner
	admin := owner || v.Role == c.Deputy
	t, member := g.Members[target]
	if content(act) {
		if act != "call" && act != "invite" && (v.Muted && (v.Until.IsZero() || at.Before(v.Until)) || !admin && g.AdminsOnly) {
			return false
		}
		return admin || !g.Disabled[act]
	}
	switch act {
	case "leave":
		return true
	case "approve", "rotate", "pin", "rename", "avatar", "description", "timer":
		return admin
	case "remove", "mute", "unmute", "ban":
		return k != target && member && t.Role != c.Owner && (owner || admin && t.Role == c.Member)
	case "unban":
		role := g.Banned[target]
		return role != "" && (owner || admin && role == c.Member)
	case "promote":
		return owner && member && t.Role == c.Member
	case "demote":
		return owner && member && t.Role == c.Deputy
	case "transfer":
		return owner && member && target != k
	case "policy", "approval", "history", "clear", "disband":
		return owner
	}
	return false
}
func (g Group) Room(kind string, at time.Time) c.Room {
	if !g.valid() {
		return c.Room{}
	}
	r := c.Room{ID: g.ID, Kind: c.Group, Version: g.Version, Members: map[c.Key]c.Seat{}}
	for k, v := range g.Members {
		r.Members[k] = c.Seat{Active: true, Role: v.Role, MaySend: content(kind) && g.Can(k, kind, c.Key{}, at), HistoryFloor: v.Floor, ClearedThrough: v.Cleared}
	}
	return r
}
func AuthorizeRemoval(a c.Actor, g Group, x m.Message, version uint64, scope string) (m.Message, r.Clean, error) {
	return r.ExpireContent(a, g.Room(x.Kind, a.At), x, version, scope)
}

// @G1c A4b
func first(k c.Key, x Member, prior c.Key, y Member) bool {
	if !prior.Valid() {
		return true
	}
	if x.Role != y.Role {
		return x.Role == c.Deputy
	}
	if x.Role == c.Deputy && x.Appointed != y.Appointed {
		return x.Appointed < y.Appointed
	}
	if x.Joined != y.Joined {
		return x.Joined < y.Joined
	}
	if k.ID == prior.ID {
		return k.Generation < prior.Generation
	}
	return k.ID < prior.ID
}
func closeGroup(g *Group) {
	g.Closed = true
	g.Link = ""
	g.Pending = nil
	g.Members = nil
	g.Banned = nil
}
func leave(g Group, k c.Key, why string) (Result, error) {
	prev, ok := g.Members[k]
	if !ok {
		return Result{}, c.Stale
	}
	delete(g.Members, k)
	delete(g.Pending, k)
	for t, v := range g.Pending {
		if v.Issuer == k {
			delete(g.Pending, t)
		}
	}
	ev := []Event{{Kind: why, Subject: k}}
	if len(g.Members) == 0 {
		closeGroup(&g)
		ev = append(ev, Event{Kind: "disbanded"})
	} else if prev.Role == c.Owner {
		var next c.Key
		for id, x := range g.Members {
			if first(id, x, next, g.Members[next]) {
				next = id
			}
		}
		v := g.Members[next]
		v.Role = c.Owner
		v.Appointed = 0
		v.Muted = false
		v.Until = time.Time{}
		g.Members[next] = v
		ev = append(ev, Event{Kind: "transferred", Subject: next})
	}
	return finish(g, true, ev, []c.Key{k}, "left")
}

// Internal cutover only. Caller locks the complete membership index.
func Depart(old Group, retired c.Key, seq uint64) (Result, error) {
	g, e := old.clone(seq)
	if e != nil {
		return Result{}, e
	}
	return leave(g, retired, "deleted")
}

// @G1c G1b G1d
func MutateMembership(a c.Actor, old Group, x Command, seq uint64) (Result, error) {
	k := a.Key()
	if a.Authorize() != nil || x.Version != old.Version || !old.Can(k, x.Action, x.Target, a.At) {
		return Result{}, c.Denied
	}
	g, e := old.clone(seq)
	if e != nil {
		return Result{}, e
	}
	t := x.Target
	v := g.Members[t]
	ev := Event{Kind: x.Action, Subject: k}
	changed := false
	switch x.Action {
	case "leave":
		return leave(g, k, "left")
	case "remove", "ban":
		if x.Action == "ban" {
			g.Banned[t] = v.Role
		}
		return leave(g, t, "removed")
	case "unban":
		delete(g.Banned, t)
		ev.Subject = t
	case "mute", "unmute":
		if x.Duration < 0 {
			return Result{}, c.Invalid
		}
		v.Muted = x.Action == "mute"
		v.Until = time.Time{}
		if v.Muted && x.Duration > 0 {
			v.Until = a.At.Add(x.Duration)
		}
		g.Members[t] = v
		ev.Subject = t
	case "promote", "demote", "transfer":
		v.Appointed = 0
		v.Role = c.Member
		if x.Action == "promote" {
			v.Role = c.Deputy
			v.Appointed = seq
			ev.Kind = "promoted"
		}
		if x.Action == "transfer" {
			before := g.Members[k]
			before.Role = c.Member
			g.Members[k] = before
			v.Role = c.Owner
			ev.Kind = "transferred"
		}
		v.Muted = false
		v.Until = time.Time{}
		g.Members[t] = v
		ev.Subject = t
		changed = true
	case "disband":
		if !x.Confirmed {
			return Result{}, c.Denied
		}
		var revoked []c.Key
		for id := range g.Members {
			revoked = append(revoked, id)
		}
		closeGroup(&g)
		return finish(g, true, []Event{{Kind: "disbanded", Subject: k}}, revoked, "closed")
	case "approval":
		g.Approval = x.On
	case "history":
		g.History = x.On
	case "rotate":
		if x.Value == "" || x.Value == g.Link {
			return Result{}, c.Invalid
		}
		n, e := c.Next(g.LinkEpoch)
		if e != nil {
			return Result{}, e
		}
		g.LinkEpoch = n
		g.Link = x.Value
		for id, v := range g.Pending {
			if !v.Direct {
				delete(g.Pending, id)
			}
		}
	case "policy":
		if x.Value == "adminsOnly" {
			g.AdminsOnly = x.On
		} else if content(x.Value) {
			g.Disabled[x.Value] = !x.On
		} else {
			return Result{}, c.Invalid
		}
	case "rename", "avatar", "description":
		if x.Value == "" {
			return Result{}, c.Invalid
		}
		g.Profile = x.Value
	case "timer", "pin":
		if x.Value == "" {
			return Result{}, c.Invalid
		}
		ev.Value = x.Value
	case "clear":
		for id, v := range g.Members {
			v.Cleared = seq
			g.Members[id] = v
		}
		changed = true
	default:
		return Result{}, c.Invalid
	}
	return finish(g, changed, []Event{ev}, nil, "changed")
}

// @G1a G1b G1c G1d
// Resolve under lock; Write must rekey, invalidate, apply C3/C4 effects, and append the ledger atomically.
type Tx interface {
	ResolveGroup(c.Actor, c.Command) (Group, p.Directory, Command, uint64, string, error)
	WriteGroup(Result) error
}

func groupChanges(old Group, res Result, d p.Directory, kind string) ([]c.Change, error) {
	switch kind {
	case "group.changed", "group.policy", "group.joined":
	default:
		return nil, c.Invalid
	}
	g := res.Next
	if g.ID == "" || g.ID != old.ID || g.Version == 0 {
		return nil, c.Stale
	}
	viewers := make(map[c.Key]bool, len(g.Members)+len(res.Revoke))
	for k := range g.Members {
		if k.Valid() && d.Live(k) {
			viewers[k] = true
		}
	}
	for _, k := range res.Revoke {
		_, seated := old.Members[k]
		_, remains := g.Members[k]
		if !seated || remains {
			return nil, c.Stale
		}
		if k.Valid() && d.Live(k) {
			viewers[k] = true
		}
	}
	if len(viewers) == 0 {
		return nil, c.Denied
	}
	out := make([]c.Change, 0, len(viewers))
	for k := range viewers {
		out = append(out, c.Change{Kind: kind, Room: g.ID, Subject: g.ID, Revision: g.Version, Audience: k, Scope: "viewer"})
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i].Audience, out[j].Audience
		if a.ID == b.ID {
			return a.Generation < b.Generation
		}
		return a.ID < b.ID
	})
	return out, nil
}

func Apply(db c.Atom, t devices.Ticket, cmd c.Command) (c.Receipt, error) {
	return c.CommitOnce(db, t, cmd, func(raw c.Transaction, a c.Actor) (c.Receipt, []c.Change, error) {
		fail := c.Receipt{}
		tx, ok := raw.(Tx)
		if !ok {
			return fail, nil, c.Unavailable
		}
		old, d, x, seq, id, e := tx.ResolveGroup(a, cmd)
		if e != nil || id == "" || old.ID != cmd.Resource {
			return fail, nil, c.Stale
		}
		if !d.Live(a.Key()) {
			return fail, nil, c.Denied
		}
		var res Result
		kind := "group.changed"
		switch cmd.Kind {
		case "createGroup":
			if old.Version != 0 {
				return fail, nil, c.Stale
			}
			res, e = Create(a, cmd.Resource, x.Value, x.Link, seq)
		case "joinGroup":
			res, e = Join(a, d, old, x, seq)
			if res.Status == "joined" {
				kind = "group.joined"
			}
		case "groupAction":
			if _, ok := old.Members[a.Key()]; !ok {
				return fail, nil, c.Denied
			}
			res, e = MutateMembership(a, old, x, seq)
			if x.Action == "policy" {
				kind = "group.policy"
			}
		default:
			return fail, nil, c.Invalid
		}
		if e != nil {
			return fail, nil, e
		}
		out, e := groupChanges(old, res, d, kind)
		if e != nil {
			return fail, nil, e
		}
		if e = tx.WriteGroup(res); e != nil {
			return fail, nil, e
		}
		g := res.Next
		return c.Receipt{EventID: id, Subject: g.ID, Seq: seq, Revision: g.Version}, out, nil
	})
}
