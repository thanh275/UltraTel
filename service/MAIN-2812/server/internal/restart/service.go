package restart

import (
	"sort"
	"time"
	a "ultratel.local/chat/internal/access"
	c "ultratel.local/chat/internal/chatcore"
	ct "ultratel.local/chat/internal/contacts"
	d "ultratel.local/chat/internal/devices"
	g "ultratel.local/chat/internal/groups"
	i "ultratel.local/chat/internal/identity"
	p "ultratel.local/chat/internal/profile"
	s "ultratel.local/chat/snapshot"
)

// @A4c
const Notice = "Người dùng này đã xóa tài khoản và bắt đầu lại."

// A peer snapshot is the projection previously visible to that peer, never the raw old profile.
type Prior struct {
	Room            c.Room
	Peer            c.Key
	Name, Avatar    string
	Friend, Blocked bool
}
type Route struct {
	Room                 c.Room
	Peer, Next           c.Key
	Name, Avatar, Notice string
	Seq                  uint64
	Frozen               bool
}
type View struct {
	Name, Avatar, Notice string
	MayAddress, Stranger bool
	After                uint64
}

func Rebind(x Prior, old, next c.Key, cut uint64, selfRestart bool) (Route, error) {
	peer, ok := x.Room.Peer(old)
	v, e := c.Next(x.Room.Version)
	if e != nil || !ok || peer != x.Peer || cut == 0 || old.ID == peer.ID || cut <= x.Room.Members[old].Cutover || cut <= x.Room.Members[peer].Cutover {
		return Route{}, c.Stale
	}
	seat := x.Room.Members[peer]
	room := c.Room{ID: x.Room.ID, Version: v, Kind: c.Direct, Members: map[c.Key]c.Seat{peer: seat}}
	route := Route{Room: room, Peer: peer, Seq: cut}
	if !selfRestart || !x.Friend || x.Blocked {
		seat.MaySend = false
		room.Members[peer] = seat
		room.Members[old] = c.Seat{}
		route.Frozen = true
		route.Name = "Tài khoản đã xóa"
		return route, nil
	}
	generation, e := c.Next(old.Generation)
	if e != nil || !next.Valid() || next.ID == old.ID || next.ID == peer.ID || next.Generation != generation || x.Name == "" {
		return Route{}, c.Invalid
	}
	route.Next = next
	route.Name = x.Name
	route.Avatar = x.Avatar
	route.Notice = Notice
	room.Members[next] = c.Seat{Active: true, MaySend: true, Cutover: cut}
	return route, nil
}

func (r Route) validFor(k c.Key) bool {
	seat, ok := r.Room.Seat(r.Peer)
	if !ok || r.Room.Kind != c.Direct || r.Seq == 0 || seat.Cutover >= r.Seq {
		return false
	}
	if r.Frozen {
		if k != r.Peer || r.Next != (c.Key{}) || seat.MaySend || r.Name != "Tài khoản đã xóa" || r.Avatar != "" || r.Notice != "" {
			return false
		}
		for other, s := range r.Room.Members {
			if other != r.Peer {
				return other.Valid() && other.ID != r.Peer.ID && s == (c.Seat{})
			}
		}
		return false
	}
	next, ok := r.Room.Peer(r.Peer)
	return ok && next == r.Next && next.ID != r.Peer.ID && r.Room.Members[next].Cutover == r.Seq &&
		(k == r.Peer || k == next) && r.Name != "" && r.Notice == Notice
}

// Do not project B's preserved metadata or notice back to the new account.
func (r Route) Present(actor c.Actor, dir p.Directory, latestVisible uint64) (View, error) {
	k := actor.Key()
	if !r.validFor(k) || r.Room.Check(actor) != nil || !dir.Live(k) {
		return View{}, c.Denied
	}
	if r.Frozen {
		return View{Name: "Tài khoản đã xóa"}, nil
	}
	if !dir.Live(r.Peer) || !dir.Live(r.Next) {
		return View{}, c.Denied
	}
	if k == r.Peer {
		return View{Name: r.Name, Avatar: r.Avatar, Notice: r.Notice, MayAddress: r.Room.Members[k].MaySend && dir.ResolvePolicy(r.Next, k, p.Message)}, nil
	}
	if latestVisible <= r.Seq || !r.Room.CanSee(k, latestVisible) {
		return View{}, c.Denied
	}
	peer, e := dir.Project(actor, r.Peer)
	if e != nil {
		return View{}, e
	}
	return View{Name: peer.Name, Avatar: peer.Avatar, After: r.Seq, Stranger: !dir.People[k].Contacts[r.Peer], MayAddress: r.Room.Members[k].MaySend && dir.ResolvePolicy(r.Peer, k, p.Message)}, nil
}
func (r Route) Accept(actor c.Actor, dir p.Directory, destination c.Key, version, seq, quotedSeq uint64) error {
	k := actor.Key()
	if r.Frozen || !r.validFor(k) || r.Room.Version != version || seq <= r.Seq || r.Room.Check(actor) != nil {
		return c.Denied
	}
	peer, ok := r.Room.Peer(k)
	if !ok || peer != destination || !dir.Live(k) || !dir.Live(peer) || !r.Room.Members[k].MaySend || !dir.ResolvePolicy(peer, k, p.Message) {
		return c.Denied
	}
	if !r.Room.CanSee(k, seq) || !r.Room.CanSee(peer, seq) {
		return c.Denied
	}
	if quotedSeq > 0 && (quotedSeq <= r.Seq || quotedSeq >= seq || !r.Room.CanSee(k, quotedSeq) || !r.Room.CanSee(peer, quotedSeq)) {
		return c.Denied
	}
	return nil
}

// @A4b A4a A4c H3b
// The independent ledger owns its own offset. The database sequence is the cutover fence.
type Locked struct {
	// Set only by the ordered handoff for a proven earlier request.
	precedesRemote bool
	// Only the authenticated SQL origin can populate this evidence.
	prior                          *priorRevocation
	Registry                       d.Registry
	Profile                        p.Person
	Direct                         []Prior
	Groups                         []g.Group
	DirectCount, GroupCount        int
	Complete                       bool
	At                             time.Time
	Last, Seq, Offset              uint64
	FreshID, FreshQR, FreshSession string
	FreshKeys                      bool
}
type Rotation struct {
	Request                                      a.Request
	New                                          a.Scope
	PromoteEraseOnly, InvalidateOpen, UnsetErase bool
}
type Effect struct {
	Domain  string
	Retired c.Key
	Through uint64
}
type Plan struct {
	Receipt     a.Receipt
	Old         c.Key
	Registry    d.Registry
	Ticket      d.Ticket
	Profile     p.Person
	Consent     ct.Consent
	Revoked     []string
	Rotation    Rotation
	Ledger      s.Tomb
	Routes      []Route
	PeerChanges []c.Change
	Departures  []g.Result
	Purge       []Effect
}

func Cutover(req a.Request, x Locked) (Plan, error) {
	none := Plan{}
	old := x.Registry.Owner
	dev, ok := x.Registry.Machines[req.Scope.Device]
	k := c.Key{ID: old.ID, Generation: old.Generation}
	p0 := x.Profile
	if !req.Scope.Valid() || req.Operation == "" || !x.Complete || !x.FreshKeys || !ok || dev.ID != req.Scope.Device || req.Scope != x.Registry.Scope(dev.ID) || !x.Registry.EraseSet || !p0.Active || p0.Key != k || p0.Name == "" || old.PhoneRef == "" || old.MailRef == "" || x.At.IsZero() || x.Offset == 0 || x.Seq <= x.Last || x.FreshID == "" || x.FreshID == old.ID || x.FreshQR == "" || x.FreshQR == p0.QR || x.FreshSession == "" || len(x.Direct) != x.DirectCount || len(x.Groups) != x.GroupCount {
		return none, c.Stale
	}
	// Cutover is also callable without the ordered SQL adapter. A revoked
	// machine must never move the account merely by supplying a complete inventory.
	// A later remote lock keeps the replacement sessionless. It must not
	// postpone an already authorized erasure behind a new local cooldown.
	if dev.Revoked != (x.prior != nil) || dev.Remote != x.precedesRemote ||
		!x.precedesRemote && x.At.Before(dev.Attempts.Until) ||
		x.prior != nil && (!x.prior.matches(req, x.Registry) || x.At.Before(x.prior.At)) {
		return none, c.Denied
	}
	gen, e := c.Next(old.Generation)
	if e != nil {
		return none, e
	}
	pin, e := c.Next(old.PinEpoch)
	if e != nil {
		return none, e
	}
	next := c.Key{ID: x.FreshID, Generation: gen}
	var revoked []string
	for id, v := range x.Registry.Machines {
		if id == "" || id != v.ID || v.Session == x.FreshSession {
			return none, c.Stale
		}
		revoked = append(revoked, id)
	}
	sort.Strings(revoked)
	reg := d.Registry{Owner: i.Owner{ID: next.ID, PhoneRef: old.PhoneRef, MailRef: old.MailRef, Generation: gen, Revision: 1, PinEpoch: pin}, Machines: map[string]d.Device{}, EraseSet: false}
	scope := reg.Scope(dev.ID)
	ticket, e := reg.Admit(scope, x.FreshSession, dev.Info, x.At)
	if e != nil {
		return none, e
	}
	// A later lock may not cancel a proven earlier erase. It must still prevent automatic admission.
	// A matching prior revocation applies only to the old session.
	// Admit has just created an independent session for a new generation.
	if dev.Remote {
		v := reg.Machines[dev.ID]
		v.Unlocked = false
		v.Remote = dev.Remote
		// A sessionless cutover is a revocation, not a failed PIN.
		// Keep Remote until explicitly released. Release alone cannot
		// reactivate the discarded session.
		v.Revoked = true
		v.Session = ""
		reg.Machines[dev.ID] = v
		ticket = d.Ticket{}
	}
	result := Plan{Old: k, Revoked: revoked, Registry: reg, Ticket: ticket, Consent: ct.Reset(next), Profile: p.Person{Key: next, Version: 1, Active: true, Name: p0.Name, Phone: p0.Phone, Username: p0.Username, QR: x.FreshQR}, Rotation: Rotation{req, scope, true, true, true}, Receipt: a.Receipt{Original: req, NewAccount: next.ID, NewGeneration: next.Generation, CutoverSeq: x.Seq}, Ledger: s.Tomb{Offset: x.Offset, Kind: "retire", Account: k.ID, Generation: k.Generation, Through: x.Seq}}
	seen := map[string]bool{}
	for _, room := range x.Groups {
		if seen[room.ID] {
			return none, c.Stale
		}
		seen[room.ID] = true
		res, e := g.Depart(room, k, x.Seq)
		if e != nil {
			return none, e
		}
		result.Departures = append(result.Departures, res)
	}
	for _, direct := range x.Direct {
		if seen[direct.Room.ID] {
			return none, c.Stale
		}
		seen[direct.Room.ID] = true
		route, e := Rebind(direct, k, next, x.Seq, true)
		if e != nil {
			return none, e
		}
		result.Routes = append(result.Routes, route)
		kind := "peer.restarted"
		if route.Frozen {
			kind = "inbox.changed"
		}
		result.PeerChanges = append(result.PeerChanges, c.Change{
			Kind: kind, Room: route.Room.ID, Subject: route.Room.ID, Scope: "viewer",
			Audience: route.Peer, Revision: route.Room.Version,
		})
	}
	for _, domain := range []string{"identity", "pin", "device", "session", "qr", "contacts", "friend_edges", "sync_consent", "inbox", "saved", "draft", "message_access", "cursor", "search", "quote", "preview", "push", "delivery", "media_grant", "upload", "quota", "call", "membership", "pending_invite", "backup_fence"} {
		result.Purge = append(result.Purge, Effect{domain, k, x.Seq})
	}
	return result, nil
}

// @A4b A4a
// A transaction serializes by old generation and immutable operation. Unknown order is a hold.
// Prepare stages only protected key transitions. Apply must persist every domain effect, receipt,
// outbox and fence together or roll back. Nothing here vouches for a concrete adapter.
type Tx interface {
	a.Journal
	LockAll(a.Request) (Locked, error)
	Prepare(Rotation) error
	Fence(s.Tomb) error
	// Apply must persist each PeerChanges intent exactly once in the same transaction
	// as the receipt, assigning a unique event ID per peer and the next sequential
	// cursor position for that owner.
	Apply(Plan) error
}
type Store interface {
	Once(a.Request, func(Tx) error) error
}

func CommitRestart(db Store, req a.Request) (a.Receipt, error) {
	var result a.Receipt
	none := result
	if db == nil || !req.Scope.Valid() || req.Operation == "" {
		return none, c.Unavailable
	}
	e := db.Once(req, func(tx Tx) error {
		if tx == nil {
			return c.Unavailable
		}
		out, previous := a.ResolveRestart(req, tx)
		switch out {
		case a.AlreadyCommitted:
			next, e := c.Next(req.Scope.Generation)
			if e != nil || previous.NewGeneration != next {
				return c.Stale
			}
			result = previous
			return nil
		case a.Reject:
			return c.Denied
		case a.ReadyForA4:
		default:
			return c.Unavailable
		}
		x, e := tx.LockAll(req)
		if e != nil {
			return e
		}
		plan, e := Cutover(req, x)
		if e != nil {
			return e
		}
		if e = tx.Prepare(plan.Rotation); e != nil {
			return e
		}
		if e = tx.Fence(plan.Ledger); e != nil {
			return e
		}
		if e = tx.Apply(plan); e != nil {
			return e
		}
		result = plan.Receipt
		return nil
	})
	if e != nil {
		return none, e
	}
	if result.Original != req || result.CutoverSeq == 0 {
		return none, c.Unavailable
	}
	return result, nil
}
