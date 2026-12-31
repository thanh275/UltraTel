// Package calls owns metadata only. Mutations run on an isolated snapshot under the transaction lock.
package calls

import (
	"errors"
	"maps"
	"time"
	"ultratel.local/chat/internal/access"
	"ultratel.local/chat/internal/alerts"
	c "ultratel.local/chat/internal/chatcore"
	p "ultratel.local/chat/internal/profile"
	"ultratel.local/chat/internal/rtc"
)

// @K1a K1b K1c K1d K1g K2a K2d
type Leg struct {
	Link                               rtc.Binding
	Epoch                              uint64
	Mic, Camera, Connected, Recovering bool
	Lost, Lease                        time.Time
}
type Invitation struct {
	From  c.Key
	Until time.Time
}
type Call struct {
	ID, Room, Mode, Result              string
	Host, Peer, Request                 c.Key
	Group                               bool
	Revision                            uint64
	Created, Started, Ended             time.Time
	Legs                                map[c.Key]Leg
	Invites                             map[c.Key]Invitation
	Audience, Removed, Joined, Declined map[c.Key]bool
}

func (x Call) Copy() Call {
	x.Legs = maps.Clone(x.Legs)
	x.Invites = maps.Clone(x.Invites)
	x.Audience = maps.Clone(x.Audience)
	x.Removed = maps.Clone(x.Removed)
	x.Joined = maps.Clone(x.Joined)
	x.Declined = maps.Clone(x.Declined)
	return x
}
func (x Call) Live() bool {
	return x.ID != "" && x.Room != "" && x.Revision > 0 && x.Ended.IsZero() && x.Result == ""
}
func (x *Call) Advance(version uint64) error {
	if !x.Live() || version != x.Revision {
		return c.Stale
	}
	n, e := c.Next(version)
	if e != nil {
		return e
	}
	x.Revision = n
	return nil
}
func (x Call) Own(a c.Actor) bool {
	l, ok := x.Legs[a.Key()]
	return ok && x.Live() && l.Link.Call == x.ID && l.Link.Room == x.Room && l.Link.Active(a) && a.At.Before(l.Lease) && (l.Lost.IsZero() || a.At.Before(l.Lost.Add(30*time.Second)))
}
func (x *Call) Seat(a c.Actor) {
	k := a.Key()
	x.Legs[k] = Leg{Link: rtc.Bind(x.Room, x.ID, a, x.Revision), Epoch: x.Revision, Lease: a.At.Add(30 * time.Second)}
	x.Audience[k] = true
	x.Joined[k] = true
	delete(x.Invites, k)
	delete(x.Declined, k)
}
func (x *Call) End(at time.Time, result string) {
	if x.Live() {
		x.Ended = at
		x.Result = result
		x.Request = c.Key{}
		clear(x.Legs)
		clear(x.Invites)
	}
}
func New(a c.Actor, r c.Room, id, mode string) (Call, error) {
	if r.Check(a) != nil || id == "" || mode != "audio" && mode != "video" || r.Kind != c.Direct && r.Kind != c.Group {
		return Call{}, c.Invalid
	}
	x := Call{ID: id, Room: r.ID, Mode: mode, Group: r.Kind == c.Group, Revision: 1, Host: a.Key(), Created: a.At, Legs: map[c.Key]Leg{}, Invites: map[c.Key]Invitation{}, Audience: map[c.Key]bool{}, Removed: map[c.Key]bool{}, Joined: map[c.Key]bool{}, Declined: map[c.Key]bool{}}
	x.Seat(a)
	return x, nil
}

// @K1a K1b K1g
func Start(a c.Actor, r c.Room, d p.Directory, id, mode string) (Call, error) {
	peer, ok := r.Peer(a.Key())
	if !ok || !d.ResolvePolicy(peer, a.Key(), p.Call) {
		return Call{}, c.Denied
	}
	x, e := New(a, r, id, mode)
	if e != nil {
		return Call{}, e
	}
	x.Peer = peer
	caller := x.Legs[x.Host]
	caller.Lease = a.At.Add(45 * time.Second)
	x.Legs[x.Host] = caller
	x.Invites[peer] = Invitation{x.Host, a.At.Add(45 * time.Second)}
	x.Audience[peer] = true
	return x, nil
}

// @K1a K1b K1h K2a
type Destination struct {
	Actor  c.Actor
	Target alerts.Target
	Prefs  alerts.Prefs
}
type Ring struct {
	Device, Mode, Call string
	Group              bool
	Revision           uint64
	Plan               alerts.Plan
	Until              time.Time
}

func (x Call) Invited(a c.Actor, r c.Room, d p.Directory) bool {
	key := a.Key()
	v, ok := x.Invites[key]
	_, in := r.Seat(key)
	_, to := r.Seat(v.From)
	return x.Live() && r.ID == x.Room && in && to && ok && !x.Removed[key] && a.At.Before(v.Until) && d.ResolvePolicy(key, v.From, p.Call) && a.Registry.Current(a.Ticket) && !a.At.IsZero() && a.Registry.State(a.Ticket.Scope.Device).Block(a.At) == access.Open
}

// Re-run with fresh eligibility immediately before each delivery, including queued push notifications.
func (x Call) Rings(r c.Room, d p.Directory, to c.Key, list []Destination) []Ring {
	out := []Ring{}
	seen := map[string]bool{}
	for _, t := range list {
		a := t.Actor
		k := a.Key()
		device := a.Ticket.Scope.Device
		if k != to || !x.Invited(a, r, d) || seen[device] {
			continue
		}
		v := x.Invites[k]
		event := alerts.Event{ID: x.ID, Kind: "call", To: k, From: v.From, Room: r, Expires: v.Until}
		plan, e := alerts.DeliverAlert(a, t.Target, d, t.Prefs, event)
		if e == nil {
			seen[device] = true
			out = append(out, Ring{device, x.Mode, x.ID, x.Group, x.Revision, plan, v.Until})
		}
	}
	return out
}
func (x *Call) Decline(a c.Actor, r c.Room, d p.Directory, v uint64) error {
	if !x.Invited(a, r, d) {
		return c.Denied
	}
	if e := x.Advance(v); e != nil {
		return e
	}
	delete(x.Invites, a.Key())
	x.Declined[a.Key()] = true
	if !x.Group {
		x.End(a.At, "declined")
	}
	return nil
}

// @K1b K1g
func (x *Call) Answer(a c.Actor, r c.Room, d p.Directory, v uint64) error {
	peer, ok := r.Peer(a.Key())
	if x.Group || !ok || peer != x.Host || x.Peer != a.Key() || len(x.Legs) != 1 || a.Authorize() != nil || !x.Invited(a, r, d) {
		return c.Denied
	}
	if e := x.Advance(v); e != nil {
		return e
	}
	x.Seat(a)
	caller := x.Legs[x.Host]
	caller.Lease = a.At.Add(30 * time.Second)
	x.Legs[x.Host] = caller
	return nil
}

var Busy = errors.New("finish existing call first")

func (x *Call) Leave(a c.Actor, v uint64) error {
	if !x.Own(a) {
		return c.Denied
	}
	if e := x.Advance(v); e != nil {
		return e
	}
	x.Depart(a.Key(), a.At)
	return nil
}
func (x *Call) Depart(k c.Key, at time.Time) {
	delete(x.Legs, k)
	if !x.Group || len(x.Legs) == 0 {
		reason := "completed"
		if x.Started.IsZero() {
			reason = "failed"
			if len(x.Invites) > 0 {
				reason = "cancelled"
			}
		}
		x.End(at, reason)
	}
}

// @K1c K1d K2b
func (x *Call) TransitionCall(a c.Actor, v uint64, action string) error {
	if !x.Own(a) || a.Authorize() != nil {
		return c.Denied
	}
	k := a.Key()
	l := x.Legs[k]
	if !l.Lost.IsZero() {
		return c.Stale
	}
	mode, ask := x.Mode, x.Request
	switch action {
	case "requestVideo":
		if x.Group || mode != "audio" || len(x.Legs) != 2 || ask.Valid() {
			return c.Denied
		}
		ask = k
	case "acceptVideo", "rejectVideo":
		if x.Group || !ask.Valid() || ask == k || mode != "audio" {
			return c.Denied
		}
		if action == "acceptVideo" {
			mode = "video"
		}
		ask = c.Key{}
	case "audio":
		if x.Group {
			return c.Denied
		}
		mode = "audio"
		ask = c.Key{}
	case "micOn", "micOff":
		l.Mic = action == "micOn"
	case "cameraOn", "cameraOff":
		if action == "cameraOn" && mode != "video" {
			return c.Denied
		}
		l.Camera = action == "cameraOn"
	default:
		return c.Invalid
	}
	if e := x.Advance(v); e != nil {
		return e
	}
	x.Request = ask
	x.Mode = mode
	l.Epoch = x.Revision
	x.Legs[k] = l
	if mode == "audio" {
		x.StopVideo()
	}
	return nil
}
func (x *Call) StopVideo() {
	for k, l := range x.Legs {
		if l.Camera {
			l.Camera = false
			l.Epoch = x.Revision
			x.Legs[k] = l
		}
	}
}

// @K1d K1h H4c
func (x *Call) Disconnect(a c.Actor) error {
	if !x.Own(a) {
		return c.Denied
	}
	k := a.Key()
	l := x.Legs[k]
	if !l.Lost.IsZero() || !x.Group && len(x.Legs) != 2 {
		return c.Stale
	}
	if e := x.Advance(x.Revision); e != nil {
		return e
	}
	l.Lost = a.At
	l.Recovering = false
	l.Camera = false
	l.Connected = false
	l.Epoch = x.Revision
	l.Lease = a.At.Add(30 * time.Second)
	x.Legs[k] = l
	return nil
}
func (x *Call) Reconnect(a c.Actor) error {
	if !x.Own(a) {
		return c.Denied
	}
	k := a.Key()
	l := x.Legs[k]
	if !x.Group && len(x.Legs) != 2 {
		return c.Stale
	}
	if l.Lost.IsZero() {
		if !l.Connected {
			return c.Stale
		}
		l.Lost = a.At
	}
	if a.At.Before(l.Lost) || !a.At.Before(l.Lost.Add(30*time.Second)) {
		return c.Stale
	}
	if e := x.Advance(x.Revision); e != nil {
		return e
	}
	l.Recovering = true
	l.Connected = false
	l.Epoch = x.Revision
	l.Camera = false
	// Never extend Lost or Lease until the media transport confirms the new connection.
	x.Legs[k] = l
	return nil
}

// @K1d K1g K1h H4a H4b
func (x *Call) Signal(a c.Actor, seat uint64, action string) error {
	if !x.Own(a) {
		return c.Denied
	}
	k := a.Key()
	l := x.Legs[k]
	if l.Link.Seat != seat {
		return c.Stale
	}
	switch action {
	case "lost":
		return x.Disconnect(a)
	case "reconnect":
		return x.Reconnect(a)
	case "screenLocked":
		l.Camera = false
	case "connected":
		if !l.Lost.IsZero() && !l.Recovering {
			return c.Stale
		}
		l.Lost = time.Time{}
		l.Recovering = false
		l.Connected = true
		l.Lease = a.At.Add(30 * time.Second)
	default:
		return c.Invalid
	}
	if e := x.Advance(x.Revision); e != nil {
		return e
	}
	if action == "screenLocked" {
		l.Epoch = x.Revision
	}
	x.Legs[k] = l
	count := 0
	for _, p := range x.Legs {
		if p.Connected {
			count++
		}
	}
	if count >= 2 && x.Started.IsZero() {
		x.Started = a.At
	}
	return nil
}
func (x Call) Authority(a c.Actor, r c.Room, d p.Directory) rtc.Authority {
	l := x.Legs[a.Key()]
	_, member := r.Seat(a.Key())
	ok := x.Own(a) && member && x.Room == r.ID && d.Live(a.Key()) && !x.Removed[a.Key()] && (l.Lost.IsZero() || l.Recovering) && ((x.Group && r.Kind == c.Group) || (!x.Group && r.Kind == c.Direct && len(x.Legs) == 2 && d.ResolvePolicy(x.Peer, x.Host, p.Call)))
	return rtc.Authority{Binding: l.Link, Epoch: l.Epoch, Allowed: ok, Group: x.Group, Mic: l.Mic, Camera: l.Camera, Video: x.Mode == "video", Until: l.Lease}
}

// @K1d K1g K2b H4c
func (x *Call) Sweep(at time.Time) error {
	if !x.Live() || at.IsZero() {
		return c.Invalid
	}
	stale := false
	for _, l := range x.Legs {
		if !at.Before(l.Lease) {
			stale = true
		}
	}
	for _, v := range x.Invites {
		if !at.Before(v.Until) {
			stale = true
		}
	}
	if !stale {
		return nil
	}
	if e := x.Advance(x.Revision); e != nil {
		return e
	}
	for k, v := range x.Invites {
		if !at.Before(v.Until) {
			delete(x.Invites, k)
			if !x.Group {
				x.End(at, "unanswered")
				return nil
			}
		}
	}
	for k, l := range x.Legs {
		if !at.Before(l.Lease) {
			if !x.Group {
				x.End(at, "failed")
				break
			}
			x.Depart(k, at)
		}
	}
	return nil
}
