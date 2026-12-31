// Package m4flow models one serialized Chat decision. No SDK, HTTP handler or database is started here.
package m4flow

import (
	"maps"
	"slices"
	"time"
	"ultratel.local/chat/internal/calls"
	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
	"ultratel.local/chat/internal/groups"
	p "ultratel.local/chat/internal/profile"
	"ultratel.local/chat/internal/restart"
	"ultratel.local/chat/internal/retention"
	"ultratel.local/chat/internal/rooms"
	"ultratel.local/chat/internal/rtc"
	"unicode/utf8"
)

// @K1a K1b K1g K1d K2a K2b K2d H4a
// All IDs have been resolved to current subject generations in this transaction.
type Input struct {
	Cmd                                    c.Command
	Call, Room, Mode, Action, Replace      string
	Revision, Seat, Epoch, Through, Before uint64
	Target                                 c.Key
	People                                 []c.Key
	IDs                                    []string
	All, Both                              bool
	Metrics                                rtc.Metrics
}
type Snapshot struct {
	Actor                      c.Actor
	Directory                  p.Directory
	Chats                      map[string]c.Room
	Groups                     map[string]groups.Group
	Registry                   map[c.Key]devices.Registry
	Active                     map[string]calls.Call
	Entries                    map[string]calls.Entry
	Labels                     map[string]string
	Cap                        retention.Period
	Sequence                   uint64
	FreshID                    string
	Capabilities               rtc.Capabilities
	Ready, LegProof, RingProof bool
	transport                  *rtc.Links     // supplied by Ledger.populate, never by a DTO
	maintenance                *controlCaller // supplied only by the private supervisor
	proposal                   bool           // detached callback without a transport capability
}

func (s Snapshot) room(id string) c.Room {
	if g, ok := s.Groups[id]; ok {
		return g.Room("call", s.Actor.At)
	}
	return s.Chats[id]
}
func (s Snapshot) rooms() map[string]c.Room {
	m := map[string]c.Room{}
	for id, v := range s.Chats {
		if v.Kind == c.Direct {
			m[id] = v
		}
	}
	for id := range s.Groups {
		m[id] = s.room(id)
	}
	return m
}

// Notice is an internal routing intent. Apply viewer/device checks again at delivery time.
type Notice struct {
	Kind, Call, Room string
	To               c.Key
	Revision         uint64
}
type Delta struct {
	Calls       map[string]calls.Call
	Entries     map[string]calls.Entry
	Tombs       []calls.Erasure
	Drop        []rtc.Fence
	Notices     []Notice
	observed    *rtc.Observation
	control     *nativeControl
	request     *nativeRequest // set only by the locked primary replay
	intent      *Input         // proposal only
	grantDigest [32]byte
	Sample      *rtc.Sample
	Grant       *rtc.Grant
	Tracks      []c.Key
	Sequence    uint64
}

func newDelta(seq uint64) Delta {
	return Delta{Calls: map[string]calls.Call{}, Entries: map[string]calls.Entry{}, Sequence: seq}
}
func (d *Delta) emit(x calls.Call, kind string, to c.Key) {
	d.Notices = append(d.Notices, Notice{kind, x.ID, x.Room, to, x.Revision})
}

// @K1g K1a K1b K1f K2a K2b H4c
func (d *Delta) save(s Snapshot, x calls.Call) error {
	old := s.Active[x.ID]
	if old.ID != "" && x.Revision <= old.Revision {
		return c.Stale
	}
	if _, dup := d.Calls[x.ID]; dup {
		return c.Stale
	}
	d.Calls[x.ID] = x
	for k, l := range old.Legs {
		n, ok := x.Legs[k]
		if !ok || n.Link != l.Link || n.Epoch != l.Epoch {
			d.Drop = append(d.Drop, rtc.Fence{Binding: l.Link, Through: l.Epoch})
			d.emit(x, "rtc.revoked", k)
		}
		if !ok && x.Group && x.Live() {
			d.emit(x, "room.removed", k)
		}
	}
	for k := range old.Invites {
		if _, ok := x.Invites[k]; !ok {
			d.emit(x, "call.silenced", k)
		}
	}
	for k, v := range x.Invites {
		if old.Invites[k] != v {
			d.emit(x, "call.ringing", k)
		}
	}
	if !x.Live() {
		n, e := c.Next(d.Sequence)
		if e != nil {
			return e
		}
		if _, exists := s.Entries[x.ID]; exists {
			return c.Stale
		}
		row, e := calls.Finish(x, n, s.Cap)
		if e != nil {
			return e
		}
		d.Sequence = n
		d.Entries[x.ID] = row
		for k := range x.Audience {
			d.emit(x, "call.ended", k)
			d.emit(x, "call.history", k)
		}
		return nil
	}
	if x.Group && old.ID == "" {
		d.emit(x, "room.invited", c.Key{})
	}
	for k, l := range x.Legs {
		if _, ok := old.Legs[k]; !ok && x.Group {
			d.emit(x, "room.joined", k)
		}
		if !l.Lost.IsZero() && old.Legs[k].Lost.IsZero() {
			d.emit(x, "call.reconnecting", k)
		}
		if x.Group {
			d.emit(x, "room.changed", k)
		} else {
			d.emit(x, "call.updated", k)
		}
	}
	return nil
}
func (d *Delta) hide(v calls.Removal) {
	d.Tombs = append(d.Tombs, v.Tombs...)
	for id, x := range v.Changed {
		d.Entries[id] = x
	}
	for _, t := range v.Tombs {
		d.Notices = append(d.Notices, Notice{"call.historyRemoved", t.Call, t.Room, t.Viewer, t.Seq})
	}
}

// @K1b K1g K2a K2d
func (d *Delta) occupy(s Snapshot, target, replace string) error {
	key := s.Actor.Key()
	found := false
	for id, v := range s.Active {
		if _, ok := v.Legs[key]; !ok || !v.Live() {
			continue
		}
		if found || id == target || id != replace {
			return calls.Busy
		}
		found = true
		old := v.Copy()
		if e := old.Advance(v.Revision); e != nil {
			return e
		}
		old.Depart(key, s.Actor.At)
		if e := d.save(s, old); e != nil {
			return e
		}
	}
	if !found && replace != "" {
		return c.Stale
	}
	return nil
}

// @K1a K1b K1d K1g K1h H4c K2a K2b
func valid(s Snapshot, x calls.Call) bool {
	if !x.Live() || len(x.Legs) == 0 {
		return false
	}
	r := s.room(x.Room)
	peer, paired := r.Peer(x.Host)
	if r.ID != x.Room || x.Group != (r.Kind == c.Group) || !x.Group && (!paired || peer != x.Peer || !s.Directory.ResolvePolicy(x.Peer, x.Host, p.Call)) {
		return false
	}
	for k, l := range x.Legs {
		_, ok := r.Seat(k)
		if !ok || x.Group && !s.Groups[x.Room].Can(k, "call", c.Key{}, s.Actor.At) || !s.Directory.Live(k) || !l.Link.Current(s.Registry[k], s.Actor.At) || !s.Actor.At.Before(l.Lease) {
			return false
		}
	}
	return true
}
func newID(s Snapshot) bool {
	_, a := s.Active[s.FreshID]
	_, b := s.Entries[s.FreshID]
	return s.FreshID != "" && !a && !b
}

// @K1g K1a K1b K1c K1d K1f K1h K2a K2b K2c K2d H4a H4b H4c
// Store serializes operation ID + canonical binding + account busy index + both calls + history counter.
// Commit only on nil: write all changes, revocation barrier and transactional outbox together.
// Replays return the original receipt, never a cached grant, name, or unfiltered state.
type Store interface {
	Atomic(devices.Ticket, c.Command, func(Snapshot) (Delta, error)) (c.Receipt, error)
}

// M4 call identifiers and Idempotency-Key are limited in characters, not bytes.
func validCallText(v string) bool {
	return v != "" && utf8.ValidString(v) && utf8.RuneCountInString(v) <= 192
}

func Execute(db Store, t devices.Ticket, in Input) (c.Receipt, error) {
	cmd := in.Cmd
	if db == nil || cmd.ID == "" || cmd.Resource == "" || cmd.ContentBinding == "" || cmd.Actor != (c.Key{ID: t.Scope.Account, Generation: t.Scope.Generation}) || !cmd.Actor.Valid() {
		return c.Receipt{}, c.Invalid
	}
	// Check the target before Atomic can return a prior receipt.
	if cmd.Kind == "issueCallGrant" || cmd.Kind == "revokeCallGrant" || cmd.Kind == "reportMedia" {
		if !validCallText(cmd.ID) || !validCallText(in.Call) || cmd.Resource != in.Call || in.Seat == 0 {
			return c.Receipt{}, c.Invalid
		}
	}
	if cmd.Kind == "signalCall" {
		if !validCallText(cmd.ID) || !validCallText(in.Call) || cmd.Resource != in.Call || in.Seat == 0 {
			return c.Receipt{}, c.Invalid
		}
		switch in.Action {
		case "connected", "lost", "reconnect", "screenLocked":
		default:
			return c.Receipt{}, c.Invalid
		}
	}
	return db.Atomic(t, cmd, func(s Snapshot) (Delta, error) {
		if s.Actor.Ticket != t {
			return Delta{}, c.Denied
		}
		d, e := decide(s, in)
		if e != nil {
			return Delta{}, e
		}
		return d, nil
	})
}
func decide(s Snapshot, in Input) (Delta, error) {
	if s.proposal {
		s.proposal = false
		in = copyCallInput(in)
		d, err := replayNative(s, in)
		d.intent = &in
		return d, err
	}
	a := s.Actor
	k := a.Key()
	op := in.Cmd.Kind
	d := newDelta(s.Sequence)
	if !a.Registry.Current(a.Ticket) || !s.Directory.Live(k) || a.At.IsZero() {
		return Delta{}, c.Denied
	}
	x := s.Active[in.Call].Copy()
	v := in.Revision
	switch op {
	case "declineCall":
		if !s.RingProof {
			return d, c.Denied
		}
	case "signalCall", "issueCallGrant", "revokeCallGrant", "reportMedia", "endCall", "leaveCallRoom":
		if !s.LegProof || !x.Own(a) {
			return d, c.Denied
		}
	default:
		if a.Authorize() != nil {
			return d, c.Denied
		}
	}
	if op == "deleteCallHistory" {
		if in.Through > s.Sequence {
			return d, c.Stale
		}
		r, e := calls.RemoveHistory(a, s.rooms(), s.Entries, in.IDs, in.All, in.Both, in.Through)
		if e != nil {
			return d, e
		}
		d.hide(r)
		return d, nil
	}
	create := op == "startCall" || op == "openCallRoom"
	if create || op == "expandCall" {
		if !newID(s) || !s.Ready || !s.Capabilities.Protected {
			return d, c.Unavailable
		}
	}
	if !create && (x.ID != in.Call || !x.Live()) {
		return d, c.Stale
	}
	if !create && op != "endCall" && op != "leaveCallRoom" && op != "revokeCallGrant" && !valid(s, x) {
		return d, c.Denied
	}
	if create || op == "joinCallRoom" || op == "answerCall" {
		if !s.Ready || !s.Capabilities.Protected {
			return d, c.Unavailable
		}
		if create && in.Replace != "" {
			return d, c.Invalid
		}
		if e := d.occupy(s, in.Call, in.Replace); e != nil {
			return d, e
		}
	}
	var e error
	r := s.room(x.Room)
	g := s.Groups[x.Room]
	switch op {
	case "startCall":
		x, e = calls.Start(a, s.room(in.Room), s.Directory, s.FreshID, in.Mode)
	case "openCallRoom":
		x, e = rooms.Open(a, s.Groups[in.Room], s.Directory, s.FreshID, in.Mode, in.People)
	case "answerCall":
		e = x.Answer(a, r, s.Directory, v)
		if e == nil {
			d.emit(x, "call.answered", k)
			d.emit(x, "call.answered", x.Host)
		}
	case "declineCall":
		e = x.Decline(a, r, s.Directory, v)
	case "endCall", "leaveCallRoom":
		if x.Group != (op == "leaveCallRoom") {
			return d, c.Invalid
		}
		if in.Seat != x.Legs[k].Link.Seat || v == 0 || v > x.Revision {
			return d, c.Stale
		}
		e = x.Leave(a, x.Revision)
	case "controlCall":
		e = x.TransitionCall(a, v, in.Action)
		if e == nil && in.Action == "requestVideo" {
			to, _ := r.Peer(k)
			d.emit(x, "call.videoRequested", to)
		}
	case "signalCall":
		if x.ID != in.Call || x.Legs[k].Link.Seat != in.Seat {
			return d, c.Stale
		}
		if in.Action == "connected" {
			if !s.Ready {
				return d, c.Unavailable
			}
			proof, err := s.transport.Observe(a, x.Authority(a, r, s.Directory), s.Capabilities)
			if err != nil {
				return d, err
			}
			d.observed = &proof
		}
		e = x.Signal(a, in.Seat, in.Action)
	case "joinCallRoom":
		e = rooms.JoinRoom(&x, a, g, s.Directory, v)
	case "inviteCallRoom":
		e = rooms.Invite(&x, a, g, s.Directory, v, in.People)
	case "manageCallRoom":
		e = rooms.Moderate(&x, a, g, v, in.Action, in.Target)
		if e == nil && in.Action == "requestMic" {
			d.emit(x, "room.requestMic", in.Target)
		}
	case "changeRoomMode":
		e = rooms.ChangeMode(&x, a, g, v, in.Mode)
	case "expandCall":
		var next calls.Call
		next, e = rooms.Expand(&x, a, s.Groups[in.Room], s.Directory, v, s.FreshID, in.People)
		if e == nil {
			if e = d.save(s, x); e != nil {
				return d, e
			}
			x = next
		}
	case "roomTracks":
		d.Tracks, e = rooms.Tracks(x, a, g, v, in.People)
		if e != nil {
			return d, e
		}
		d.emit(x, "room.tracks", k)
		return d, nil
	case "issueCallGrant", "reportMedia", "revokeCallGrant":
		return media(s, x, in)
	default:
		return d, c.Invalid
	}
	if e != nil {
		return d, e
	}
	if e = d.save(s, x); e != nil {
		return d, e
	}
	return d, nil
}

// @H4a H4b H4c K1d K1e K2b
func media(s Snapshot, x calls.Call, in Input) (Delta, error) {
	a := s.Actor
	k := a.Key()
	d := newDelta(s.Sequence)
	l := x.Legs[k]
	if l.Link.Seat != in.Seat || !x.Own(a) {
		return d, c.Denied
	}
	auth := x.Authority(a, s.room(x.Room), s.Directory)
	switch in.Cmd.Kind {
	case "issueCallGrant":
		if !s.Ready {
			return d, c.Unavailable
		}
		v, e := rtc.AuthorizeRoom(a, auth, s.Capabilities)
		if e != nil {
			return d, e
		}
		d.Grant = &v
		d.emit(x, "rtc.authorized", k)
	case "reportMedia":
		if in.Epoch != l.Epoch {
			return d, c.Stale
		}
		if !s.Ready {
			return d, c.Unavailable
		}
		proof, e := s.transport.Observe(a, auth, s.Capabilities)
		if e != nil {
			return d, e
		}
		d.observed = &proof
		sample, e := proof.Sample(a, auth, s.Capabilities, in.Metrics)
		if e != nil {
			return d, e
		}
		d.Sample = &sample
		d.emit(x, "rtc.quality", k)
	case "revokeCallGrant":
		if l.Epoch != in.Epoch {
			return d, c.Stale
		}
		if e := x.Advance(x.Revision); e != nil {
			return d, e
		}
		l.Epoch = x.Revision
		l.Camera = false
		l.Mic = false
		l.Connected = false
		x.Legs[k] = l
		if e := d.save(s, x); e != nil {
			return Delta{}, e
		}
	default:
		return d, c.Invalid
	}
	return d, nil
}

// @K1f K1g K1h K2a K2b
func History(s Snapshot, before uint64) (calls.Page, error) {
	return calls.CallHistory(s.Actor, s.rooms(), s.Entries, s.Labels, s.Sequence, before)
}

type State struct {
	Call, Room, Mode, Phase string
	Group                   bool
	Seat, Revision          uint64
	Participants            map[c.Key]Participant
	Requester               c.Key
}
type Participant struct {
	Role        string
	Mic, Camera bool
}

func GetCall(s Snapshot, id string) (State, error) {
	x := s.Active[id]
	if !validCallText(id) || x.ID != id || !validCallText(x.Room) || x.Revision == 0 {
		return State{}, c.Denied
	}
	a := s.Actor
	k := a.Key()
	r := s.room(x.Room)
	if r.Check(a) != nil || !valid(s, x) || x.Removed[k] || !x.Group && !x.Own(a) && !x.Invited(a, r, s.Directory) {
		return State{}, c.Denied
	}
	v := State{Call: x.ID, Room: x.Room, Mode: x.Mode, Phase: "ringing", Group: x.Group, Revision: x.Revision, Participants: map[c.Key]Participant{}}
	if !x.Own(a) {
		return v, nil
	}
	v.Seat = x.Legs[k].Link.Seat
	v.Requester = x.Request
	v.Phase = "connecting"
	if !x.Started.IsZero() {
		v.Phase = "active"
	}
	if !x.Group && len(x.Invites) > 0 {
		v.Phase = "ringing"
	}
	for key, l := range x.Legs {
		if !l.Lost.IsZero() {
			v.Phase = "reconnecting"
		}
		role := r.Members[key].Role
		if !x.Group {
			role = "peer"
			if key == x.Host {
				role = "caller"
			}
		}
		v.Participants[key] = Participant{role, l.Mic, l.Camera}
	}
	return v, nil
}

// @K1a K1b K1h K2a
func Fanout(s Snapshot, id string, to c.Key, dst []calls.Destination) []calls.Ring {
	x := s.Active[id]
	if !validCallText(id) || x.ID != id || !valid(s, x) {
		return nil
	}
	if _, joined := x.Legs[to]; joined {
		return nil
	}
	r := s.room(x.Room)
	if !x.Group {
		peer, ok := r.Peer(to)
		_, host := x.Legs[x.Host]
		invite, invited := x.Invites[to]
		if to != x.Peer || !ok || peer != x.Host || len(x.Legs) != 1 || !host ||
			!invited || invite.From != x.Host || !s.Actor.At.Before(invite.Until) ||
			x.Joined[to] || x.Declined[to] || x.Removed[to] || x.Mode != "audio" && x.Mode != "video" {
			return nil
		}
	}
	return x.Rings(r, s.Directory, to, dst)
}

// @K1g K1h K1d K2b H4c K1f
// Maintenance, changes in G1/registry and the A4 transaction use the same diff and barrier as user operations.
func Sweep(s Snapshot, at time.Time, retired c.Key) (Delta, error) {
	if at.IsZero() {
		return Delta{}, c.Invalid
	}
	d := newDelta(s.Sequence)
	// Finishing calls allocates consecutive history sequences. Independent
	// SQL replay must allocate each sequence to the same call.
	for _, id := range slices.Sorted(maps.Keys(s.Active)) {
		old := s.Active[id]
		if !old.Live() {
			continue
		}
		x := old.Copy()
		if e := x.Sweep(at); e != nil {
			return Delta{}, e
		}
		if x.Live() && x.Group {
			if e := rooms.Reconcile(&x, s.Groups[x.Room], at); e != nil {
				return Delta{}, e
			}
		}
		if x.Live() {
			direct, projected := s.Chats[x.Room]
			peer, paired := direct.Peer(x.Host)
			for k, l := range x.Legs {
				if k == retired || !l.Link.Current(s.Registry[k], at) || !s.Directory.Live(k) ||
					x.Group && !s.Groups[x.Room].Can(k, "call", c.Key{}, at) ||
					!x.Group && (projected && (!paired || peer != x.Peer) || x.Peer == retired || !s.Directory.ResolvePolicy(x.Peer, x.Host, p.Call)) {
					if e := x.Advance(x.Revision); e != nil {
						return Delta{}, e
					}
					x.Depart(k, at)
				}
			}
		}
		for k, v := range x.Invites {
			if k == retired || v.From == retired || !s.Directory.ResolvePolicy(k, v.From, p.Call) ||
				x.Group && (!s.Groups[x.Room].Can(k, "call", c.Key{}, at) || !s.Groups[x.Room].Can(v.From, "call", c.Key{}, at)) {
				if e := x.Advance(x.Revision); e != nil {
					return Delta{}, e
				}
				delete(x.Invites, k)
				if !x.Group {
					x.End(at, "cancelled")
				}
			}
		}
		if x.Revision != old.Revision {
			if e := d.save(s, x); e != nil {
				return Delta{}, e
			}
		}
	}
	rows := maps.Clone(s.Entries)
	if rows == nil {
		rows = map[string]calls.Entry{}
	}
	maps.Copy(rows, d.Entries)
	d.hide(calls.ExpireHistory(rows, at, retired))
	return d, nil
}
func Retire(s Snapshot, plan restart.Plan, at time.Time) (Delta, error) {
	if !plan.Old.Valid() || plan.Registry.Owner.ID == "" || plan.Registry.Owner.ID == plan.Old.ID {
		return Delta{}, c.Invalid
	}
	return Sweep(s, at, plan.Old)
}

// @K1d K1h H4c
// Trusted link observer handles a lost connection when the handset cannot send a signal.
func Lost(s Snapshot, b rtc.Binding) (Delta, error) {
	d := newDelta(s.Sequence)
	x := s.Active[b.Call].Copy()
	if x.Legs[s.Actor.Key()].Link != b || !x.Own(s.Actor) {
		return Delta{}, c.Denied
	}
	if e := x.Disconnect(s.Actor); e != nil {
		return Delta{}, e
	}
	if e := d.save(s, x); e != nil {
		return Delta{}, e
	}
	return d, nil
}

// @K1e H4b H4a H4c
// Only the adapter feeds authenticated, measured transport stats here. Client estimates are advisory.
func Forward(s Snapshot, gate rtc.Gate, g rtc.Grant, stats rtc.Metrics, track rtc.Track) error {
	x := s.Active[g.Binding.Call]
	a := s.Actor
	auth := x.Authority(a, s.room(x.Room), s.Directory)
	auth.Allowed = auth.Allowed && valid(s, x) && s.Ready
	if e := rtc.Enforce(gate, g, a, auth, s.Capabilities); e != nil {
		return e
	}
	return rtc.PermitTrack(a, auth, s.Capabilities, g, stats, track)
}
