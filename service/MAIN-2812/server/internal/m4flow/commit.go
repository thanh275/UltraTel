package m4flow

import (
	"context"
	"maps"
	"sync"
	"time"
	"ultratel.local/chat/internal/calls"
	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
	"ultratel.local/chat/internal/restart"
	"ultratel.local/chat/internal/rtc"
)

// @K1g K1b K2a K2b K2d H4c
// Single-process metadata coordinator. Authority reads must be serialized with registry/G1 changes.
// The per-process lock is not distributed exclusion or persistent storage.
type Authority interface {
	Resolve(devices.Ticket, c.Command) (Snapshot, error)
	// Commit state and outbox atomically, including a media barrier before acknowledging; no raw grants in outbox.
	Commit(c.Command, Delta) (string, error)
}
type opKey struct {
	Actor c.Key
	ID    string
}
type recorded struct {
	Receipt         c.Receipt
	Session, Device string
}
type Ledger struct {
	// Immutable after publication to NativeRows. Standalone ledgers are
	// never accepted for a native request.
	attachment context.Context
	mu         sync.Mutex
	source     Authority
	active     map[string]calls.Call
	entries    map[string]calls.Entry
	seq        uint64
	seen       map[opKey]recorded
	links      rtc.Links
	issued     map[rtc.Binding]issuedGrant
}

func NewLedger(source Authority) *Ledger {
	return &Ledger{source: source, issued: make(map[rtc.Binding]issuedGrant), active: map[string]calls.Call{}, entries: map[string]calls.Entry{}, seen: map[opKey]recorded{}}
}
func (l *Ledger) populate(s *Snapshot) {
	s.transport = &l.links
	s.Active = l.active
	s.Entries = l.entries
	s.Sequence = l.seq
}
func (l *Ledger) check(d Delta) error {
	if d.Sequence < l.seq {
		return c.Stale
	}
	occupied := map[c.Key]bool{}
	all := maps.Clone(l.active)
	maps.Copy(all, d.Calls)
	for id, x := range all {
		if id == "" || x.ID != id {
			return c.Invalid
		}
		if !x.Live() {
			continue
		}
		limit := 2
		if x.Group {
			limit = 20
			if x.Mode == "video" {
				limit = 10
			}
		}
		if len(x.Legs) == 0 || len(x.Legs) > limit {
			return c.Invalid
		}
		for k, v := range x.Legs {
			if occupied[k] || v.Link.Who != k || v.Link.Call != id || v.Link.Room != x.Room || v.Epoch == 0 || v.Link.Seat == 0 || v.Link.Seat > v.Epoch || v.Epoch > x.Revision {
				return c.Stale
			}
			occupied[k] = true
		}
	}
	return nil
}
func (l *Ledger) commit(cmd c.Command, d Delta) (string, error) {
	if e := l.check(d); e != nil {
		return "", e
	}
	if _, rows := l.nativeSource(); rows != nil && d.control == nil && !rows.admitted(d.request, cmd) {
		return "", c.Denied
	}
	var event string
	var e error
	// A transport-dependent commit does not issue or drop handles. Authority
	// must not call back into the ledger or acquire the RT lock again here.
	if proof := d.observed; proof != nil {
		if len(d.Drop) != 0 || d.Grant != nil || cmd.Kind != "signalCall" && cmd.Kind != "reportMedia" {
			return "", c.Invalid
		}
		d.observed = nil
		e = proof.WhileCurrent(func() error {
			var err error
			if sql, rows := l.nativeSource(); rows != nil {
				event, err = sql.commitObserved(cmd, detachedDelta(d), proof)
			} else {
				event, err = l.source.Commit(cmd, detachedDelta(d))
			}
			return err
		})
	} else {
		if d.control != nil && !d.control.live() {
			return "", c.Denied
		}
		for _, f := range d.Drop {
			l.links.Invalidate(f)
			if g, ok := l.issued[f.Binding]; ok && g.Epoch <= f.Through {
				delete(l.issued, f.Binding)
			}
		}
		event, e = l.source.Commit(cmd, detachedDelta(d))
	}
	if e != nil {
		return "", e
	}
	if event == "" {
		return "", c.Unavailable
	}
	if d.Grant != nil {
		l.issued[d.Grant.Binding] = issuedGrant{*d.Grant, cmd}
	}
	for id, x := range d.Calls {
		if !x.Live() {
			delete(l.active, id)
		} else {
			l.active[id] = x.Copy()
		}
	}
	maps.Copy(l.entries, copiedHistory(d.Entries))
	l.seq = d.Sequence
	return event, nil
}

// @K1g K1a K1b K1f K1d K2a K2b K2d H4a H4c
func (l *Ledger) Atomic(t devices.Ticket, cmd c.Command, change func(Snapshot) (Delta, error)) (c.Receipt, error) {
	if l == nil || l.source == nil || change == nil {
		return c.Receipt{}, c.Unavailable
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	s, e := l.source.Resolve(t, cmd)
	if e != nil {
		return c.Receipt{}, e
	}
	a := s.Actor
	if a.At.IsZero() || a.Ticket != t || !a.Registry.Current(t) || a.Key() != cmd.Actor || cmd.ID == "" || cmd.ContentBinding == "" {
		return c.Receipt{}, c.Denied
	}
	k := opKey{cmd.Actor, cmd.ID}
	if prior, ok := l.seen[k]; ok {
		if prior.Receipt.Command != cmd || prior.Device != t.Scope.Device || prior.Session != t.Session || a.Authorize() != nil {
			return c.Receipt{}, c.Stale
		}
		return prior.Receipt, nil
	}
	d, e := l.approved(t, cmd, s, change)
	if e != nil {
		return c.Receipt{}, e
	}
	id, e := l.commit(cmd, d)
	if e != nil {
		return c.Receipt{}, e
	}
	subject := cmd.Resource
	rev := max(uint64(1), d.Sequence)
	if cmd.Kind == "startCall" || cmd.Kind == "openCallRoom" || cmd.Kind == "expandCall" {
		subject = s.FreshID
	}
	if x, ok := d.Calls[subject]; ok {
		rev = x.Revision
	}
	receipt := c.Receipt{Command: cmd, Subject: subject, EventID: id, At: a.At, Seq: d.Sequence, Revision: rev}
	l.seen[k] = recorded{receipt, t.Session, t.Scope.Device}
	return receipt, nil
}

// @K1h K1f K1g
// Only authenticated read paths return projections. The adapter verifies an opaque history cursor before setting Before.
func (l *Ledger) Read(t devices.Ticket, in Input) (any, error) {
	if l == nil || l.source == nil {
		return nil, c.Unavailable
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	s, e := l.source.Resolve(t, in.Cmd)
	if e != nil {
		return nil, e
	}
	if s.Actor.Ticket != t || s.Actor.Key() != in.Cmd.Actor || s.Actor.Authorize() != nil || !s.Directory.Live(s.Actor.Key()) {
		return nil, c.Denied
	}
	l.populate(&s)
	switch in.Cmd.Kind {
	case "getCall":
		if !validCallText(in.Call) || in.Cmd.Resource != in.Call {
			return nil, c.Denied
		}
		return GetCall(s, in.Call)
	case "callHistory":
		if in.Before != 0 {
			if in.Through == 0 || in.Through > s.Sequence {
				return nil, c.Stale
			}
			s.Sequence = in.Through
		}
		return History(s, in.Before)
	}
	return nil, c.Invalid
}

// @K1g K1h K1d K2b H4c K1f
// Called from the protected control plane, never from public JSON. A4 must fail if this transaction fails.
func (l *Ledger) Control(s Snapshot, cmd c.Command, at time.Time, plan *restart.Plan, lost *rtc.Binding) error {
	if l == nil || l.source == nil || at.IsZero() || s.Actor.At != at || plan != nil && lost != nil {
		return c.Invalid
	}
	plan, lost = freezeCallControl(plan, lost)
	l.mu.Lock()
	defer l.mu.Unlock()
	// A SQL ledger must admit and reconstruct the control operation under
	// a primary snapshot before any local or transport invalidation.
	if a, rows := l.nativeSource(); rows != nil {
		return l.runControl(a, rows, s.maintenance, cmd, at, plan, lost)
	}
	if s.maintenance != nil || maintenanceKind(cmd.Kind) {
		return c.Denied
	}
	l.populate(&s)
	s = detachedSnapshot(s)
	var d Delta
	var e error
	switch {
	case plan != nil:
		d, e = Retire(s, *plan, at)
	case lost != nil:
		d, e = Lost(s, *lost)
	default:
		d, e = Sweep(s, at, c.Key{})
	}
	if e != nil {
		return e
	}
	if len(d.Calls) == 0 && len(d.Entries) == 0 {
		return nil
	}
	_, e = l.commit(cmd, d)
	return e
}

// RT only. The adapter passes a live protected channel on installation; a
// grant receipt alone has no way to enter Links. Call the returned closure
// on detach even if the same seat has already installed a replacement.
func (l *Ledger) AttachTransport(t devices.Ticket, cmd c.Command, channel rtc.Connected) (func(), error) {
	if l == nil || l.source == nil || channel == nil || cmd.Kind != "issueCallGrant" {
		return nil, c.Invalid
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	prev, ok := l.seen[opKey{cmd.Actor, cmd.ID}]
	if !ok || prev.Receipt.Command != cmd || prev.Session != t.Session || prev.Device != t.Scope.Device {
		return nil, c.Stale
	}
	s, e := l.source.Resolve(t, cmd)
	if e != nil {
		return nil, e
	}
	l.populate(&s)
	a := s.Actor
	x, ok := l.active[cmd.Resource]
	if !ok || a.Ticket != t || a.Key() != cmd.Actor || !s.Ready || !s.LegProof || !x.Own(a) || !valid(s, x) {
		return nil, c.Denied
	}
	auth := x.Authority(a, s.room(x.Room), s.Directory)
	g, ok := l.issued[auth.Binding]
	if !ok || g.operation != cmd || !g.Issued.Equal(prev.Receipt.At) {
		return nil, c.Stale
	}
	return l.links.Bind(g.Grant, channel, a, auth, s.Capabilities)
}

type issuedGrant struct {
	rtc.Grant
	operation c.Command
}

// Only the protected RT control stream can supply a Connected implementation.
// Unsubscribe on shutdown; the adapter retires the previous callback on rebind.
type TransportFeed interface {
	OnConnected(func(devices.Ticket, c.Command, rtc.Connected) (func(), error)) (func(), error)
}

func NewLinkedLedger(source Authority, feed TransportFeed) (*Ledger, func(), error) {
	if source == nil || feed == nil {
		return nil, nil, c.Unavailable
	}
	l := NewLedger(source)
	stop, e := feed.OnConnected(l.AttachTransport)
	if e != nil || stop == nil {
		if stop != nil {
			stop()
		}
		return nil, nil, c.Unavailable
	}
	return l, stop, nil
}
