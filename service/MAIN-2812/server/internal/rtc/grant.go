// Package rtc describes the boundary between Chat and the media service. No content keys here.
package rtc

import (
	"time"
	"ultratel.local/chat/internal/access"
	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
	"sync"
)

// @H4a H4b H4c
type Binding struct {
	Room, Call       string
	Who              c.Key
	Device, Session  string
	Generation, Seat uint64
}

func Bind(room, call string, a c.Actor, seat uint64) Binding {
	return Binding{room, call, a.Key(), a.Ticket.Scope.Device, a.Ticket.Session, a.Ticket.Scope.PinEpoch, seat}
}

// Epoch may change when chat relocks. The current ticket, same login, PIN epoch and seat remain mandatory.
func (b Binding) Active(a c.Actor) bool {
	return b.Room != "" && b.Call != "" && b.Seat != 0 && !a.At.IsZero() && a.Registry.Current(a.Ticket) && b == Bind(b.Room, b.Call, a, b.Seat) && a.Registry.State(b.Device).Block(a.At) == access.Open
}
func (b Binding) Current(reg devices.Registry, at time.Time) bool {
	d := reg.Machines[b.Device]
	return b.Active(c.Actor{Registry: reg, Ticket: devices.Ticket{Scope: reg.Scope(b.Device), Session: d.Session, Epoch: d.Epoch}, At: at})
}

type Authority struct {
	Binding                            Binding
	Epoch                              uint64
	Allowed, Group, Mic, Camera, Video bool
	Until                              time.Time
}
type Capabilities struct{ Protected, Ready, RelayAuthenticated, SFU, Direct, PeerAddressApproved, ForceRelay bool }
type Grant struct {
	Binding       Binding
	Epoch         uint64
	Route         string
	Issued, Until time.Time
	Mic, Camera   bool
}

// @H4b H4a
func ChooseRoute(group bool, k Capabilities) (string, error) {
	if !k.Protected || !k.Ready {
		return "", c.Unavailable
	}
	if group {
		if !k.SFU || k.ForceRelay && !k.RelayAuthenticated {
			return "", c.Unavailable
		}
		if k.ForceRelay {
			return "sfu-relay", nil
		}
		return "sfu", nil
	}
	if k.Direct && k.PeerAddressApproved && !k.ForceRelay {
		return "direct", nil
	}
	if k.RelayAuthenticated {
		return "relay", nil
	}
	return "", c.Unavailable
}

// @H4a H4c
// Authority and capability evidence come from the live seat lookup and trusted adapter, never from the body.
func AuthorizeRoom(a c.Actor, s Authority, k Capabilities) (Grant, error) {
	if !s.Allowed || s.Epoch == 0 || !s.Binding.Active(a) || !a.At.Before(s.Until) || s.Camera && !s.Video {
		return Grant{}, c.Denied
	}
	route, e := ChooseRoute(s.Group, k)
	if e != nil {
		return Grant{}, e
	}
	until := a.At.Add(20 * time.Second)
	if s.Until.Before(until) {
		until = s.Until
	}
	return Grant{s.Binding, s.Epoch, route, a.At, until, s.Mic, s.Camera}, nil
}
func (g Grant) Validate(a c.Actor, s Authority, k Capabilities) error {
	v, e := AuthorizeRoom(a, s, k)
	if e != nil || g.Issued.IsZero() || a.At.Before(g.Issued) || !a.At.Before(g.Until) || g.Until.After(g.Issued.Add(20*time.Second)) || g.Until.After(v.Until) || g.Binding != v.Binding || g.Epoch != v.Epoch || g.Route != v.Route || g.Mic != v.Mic || g.Camera != v.Camera {
		return c.Denied
	}
	return nil
}

// @H4c H4a
type Fence struct {
	Binding Binding
	Through uint64
}

func Revoke(g Grant) Fence { return Fence{g.Binding, g.Epoch} }

// A working adapter must drop existing transports on revocation, not just reject future joins.
type Gate interface {
	Drop(Fence) error
	Permit(Grant) error
}

func Enforce(port Gate, g Grant, a c.Actor, s Authority, k Capabilities) error {
	if port == nil {
		return c.Unavailable
	}
	if e := g.Validate(a, s, k); e != nil {
		if err := port.Drop(Revoke(g)); err != nil {
			return err
		}
		return e
	}
	if e := port.Permit(g); e != nil {
		// Permit may have partially installed the grant, so revoke it on failure.
		if err := port.Drop(Revoke(g)); err != nil {
			return err
		}
		return e
	}
	return nil
}

// @H4b K1e
// The chat file encoder does not consume these stream decisions.
type Metrics struct{ RTT, Jitter, LossPermille, UpKbps int }
type Quality struct {
	Height int
	Weak   bool
}

func Adapt(v Metrics, video bool) (Quality, error) {
	if v.RTT < 0 || v.Jitter < 0 || v.LossPermille < 0 || v.LossPermille > 1000 || v.UpKbps < 0 {
		return Quality{}, c.Invalid
	}
	h := 720
	switch {
	case v.UpKbps < 160 || v.LossPermille >= 200:
		h = 0
	case v.UpKbps < 400 || v.RTT > 600 || v.LossPermille >= 100 || v.Jitter > 120:
		h = 180
	case v.UpKbps < 1200 || v.RTT > 300 || v.LossPermille >= 45 || v.Jitter > 60:
		h = 360
	}
	weak := h < 720
	if !video {
		h = 0
	}
	return Quality{h, weak}, nil
}

type Sample struct {
	Binding      Binding
	At           time.Time
	Quality      Quality
	Measurements Metrics
}

func Report(g Grant, a c.Actor, s Authority, k Capabilities, v Metrics) (Sample, error) {
	if err := g.Validate(a, s, k); err != nil {
		return Sample{}, err
	}
	q, err := Adapt(v, s.Video)
	if err != nil {
		return Sample{}, err
	}
	return Sample{g.Binding, a.At, q, v}, nil
}

// @K1e H4b H4c
// Recompute publisher policy at the forwarding boundary instead of trusting track metadata from the app.
type Track struct {
	Source string
	Height int
}

func PermitTrack(a c.Actor, s Authority, k Capabilities, g Grant, v Metrics, t Track) error {
	if e := g.Validate(a, s, k); e != nil {
		return e
	}
	switch t.Source {
	case "mic":
		if g.Mic && t.Height == 0 {
			return nil
		}
	case "camera":
		q, e := Adapt(v, s.Video)
		if e == nil && g.Camera && t.Height > 0 && t.Height <= q.Height {
			return nil
		}
	}
	return c.Denied
}

// Connected is supplied by the authenticated RT adapter, never the request or
// the room phase. Hold guards the installed channel against loss / rebind for
// the synchronous callback; Grant is read from that channel, not echoed by CH.
type Connected interface {
	Hold(func(Grant) error) error
}
type channel struct { grant Grant; source Connected }
type Links struct {
	mu sync.Mutex
	live map[Binding]*channel
	floor map[Binding]uint64
}

// Bind only an observed channel. The closure belongs to this installation;
// a late close of a previous handle cannot retire its replacement.
func (l *Links) Bind(g Grant, source Connected, a c.Actor, auth Authority, caps Capabilities) (func(),error) {
	if l==nil || source==nil || g.Validate(a,auth,caps)!=nil { return nil,c.Denied }
	entry:=&channel{g,source}; b:=g.Binding
	l.mu.Lock(); defer l.mu.Unlock()
	if l.live==nil { l.live=make(map[Binding]*channel) }
	if l.floor[b]>=g.Epoch { return nil,c.Stale }
	if prior:=l.live[b]; prior!=nil && (prior.grant.Epoch>g.Epoch ||
		prior.grant.Epoch==g.Epoch && !prior.grant.Issued.Before(g.Issued)) { return nil,c.Stale }
	seen:=false
	err:=source.Hold(func(actual Grant) error {
		if seen || actual!=g || !time.Now().Before(g.Until) { return c.Denied }
		seen=true; return nil
	})
	if err!=nil || !seen { return nil,c.Unavailable }
	l.live[b]=entry
	return func(){ l.mu.Lock(); defer l.mu.Unlock(); if l.live[b]==entry { delete(l.live,b) } },nil
}

// Fence locally before asking RT to tear down the transport. A failed Drop
// must be retried at RT; removing eligibility here is not a teardown receipt.
func (l *Links) Invalidate(f Fence) {
	if l==nil { return }
	l.mu.Lock(); defer l.mu.Unlock()
	if l.floor==nil { l.floor=make(map[Binding]uint64) }
	if l.floor[f.Binding]<f.Through { l.floor[f.Binding]=f.Through }
	if current:=l.live[f.Binding]; current!=nil && current.grant.Epoch<=f.Through { delete(l.live,f.Binding) }
}

// Token fields are private and process-local. Never serialize an RT handle.
type Observation struct { links *Links; entry *channel }
func (l *Links) Observe(a c.Actor, auth Authority, caps Capabilities) (Observation,error) {
	if l==nil { return Observation{},c.Unavailable }
	l.mu.Lock(); entry:=l.live[auth.Binding]; l.mu.Unlock()
	if entry==nil || entry.grant.Validate(a,auth,caps)!=nil { return Observation{},c.Denied }
	o:=Observation{l,entry}
	if err:=o.WhileCurrent(func()error{return nil}); err!=nil { return Observation{},err }
	return o,nil
}
func (o Observation) WhileCurrent(commit func()error) error {
	l,entry:=o.links,o.entry
	if l==nil || entry==nil || commit==nil { return c.Unavailable }
	l.mu.Lock(); defer l.mu.Unlock()
	g:=entry.grant
	if l.live[g.Binding]!=entry || l.floor[g.Binding]>=g.Epoch { return c.Stale }
	called:=false
	var result error
	err:=entry.source.Hold(func(actual Grant)error{
		now:=time.Now()
		if called || actual!=g || now.Before(g.Issued) || !now.Before(g.Until) { return c.Denied }
		called=true; result=commit(); return result
	})
	if !called { return c.Denied }; if result!=nil { return result }; return err
}
func (o Observation) Sample(a c.Actor, auth Authority, caps Capabilities, v Metrics) (Sample,error) {
	if o.entry==nil { return Sample{},c.Denied }
	return Report(o.entry.grant,a,auth,caps,v)
}
