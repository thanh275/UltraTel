package m5runtime

import (
	"context"
	"database/sql"
	"maps"
	"sync"

	c "ultratel.local/chat/internal/chatcore"
	flow "ultratel.local/chat/internal/chatflow"
	"ultratel.local/chat/internal/m3flow"
	"ultratel.local/chat/internal/profile"
	"ultratel.local/chat/internal/quota"
	r "ultratel.local/chat/internal/retention"
)

type quotaDomain struct {
	m3flow.DomainHost
	ctx   context.Context
	tx    *sql.Tx
	fence quotaFence
	mu    sync.Mutex
	pending *quotaReservation
}

type quotaReservation struct {
	actor   c.Actor
	hold    quota.Hold
	policy  quota.Policy
	version uint64
}

func (d *quotaDomain) ledger() quota.Ledger {
	return quota.Ledger{Ctx: d.ctx, Tx: d.tx, Environment: d.fence.environment}
}

var _ m3flow.DomainHost = (*quotaDomain)(nil)

func (f quotaFence) domain(open m3flow.OpenDomain) m3flow.OpenDomain {
	if open == nil {
		return nil
	}
	return func(ctx context.Context, tx *sql.Tx) (m3flow.DomainHost, error) {
		if nilChatPort(ctx) || ctx.Err() != nil || tx == nil {
			return nil, c.Unavailable
		}
		host, err := open(ctx, tx)
		if err != nil {
			return nil, err
		}
		if ctx.Err() != nil || nilChatPort(host) {
			return nil, c.Unavailable
		}
		return &quotaDomain{DomainHost: host, ctx: ctx, tx: tx, fence: f}, nil
	}
}

func (d *quotaDomain) authorize(a c.Actor) error {
	if d == nil || nilChatPort(d.DomainHost) || nilChatPort(d.ctx) || d.ctx.Err() != nil || d.tx == nil {
		return c.Unavailable
	}
	return a.Authorize()
}

func (d *quotaDomain) PrepareHold(a c.Actor, cmd c.Command, kind string, size int64) (quota.Policy, quota.Book, quota.Hold, string, error) {
	if d == nil {
		return quota.Policy{}, quota.Book{}, quota.Hold{}, "", c.Unavailable
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.pending = nil
	if err := d.authorize(a); err != nil {
		return quota.Policy{}, quota.Book{}, quota.Hold{}, "", err
	}
	if cmd.Actor != a.Key() {
		return quota.Policy{}, quota.Book{}, quota.Hold{}, "", c.Denied
	}
	original := a
	original.Registry = a.Registry.Copy()
	// The host may read snapshots, bind the command and allocate IDs only.
	// It must not write the SQL quota ledger.
	p, book, hold, event, err := d.DomainHost.PrepareHold(a, cmd, kind, size)
	if err != nil {
		return quota.Policy{}, quota.Book{}, quota.Hold{}, "", err
	}
	if d.ctx.Err() != nil {
		return quota.Policy{}, quota.Book{}, quota.Hold{}, "", c.Unavailable
	}
	if book.Owner != a.Key() || hold.Owner != a.Key() {
		return quota.Policy{}, quota.Book{}, quota.Hold{}, "", c.Denied
	}
	canonical, err := d.fence.locked(d.ctx, d.tx, a, &p)
	if err != nil {
		return quota.Policy{}, quota.Book{}, quota.Hold{}, "", err
	}
	if d.ctx.Err() != nil {
		return quota.Policy{}, quota.Book{}, quota.Hold{}, "", c.Unavailable
	}
	locked, err := d.ledger().Lock(a)
	if err != nil {
		return quota.Policy{}, quota.Book{}, quota.Hold{}, "", err
	}
	if !quota.SameBook(locked, book) {
		return quota.Policy{}, quota.Book{}, quota.Hold{}, "", c.Stale
	}
	if hold.ID == "" || hold.Object != cmd.Resource || hold.Kind != kind || hold.Bytes != size || !hold.Until.After(original.At) || event == "" {
		return quota.Policy{}, quota.Book{}, quota.Hold{}, "", c.Invalid
	}
	if _, exists := locked.Holds[hold.ID]; exists {
		return quota.Policy{}, quota.Book{}, quota.Hold{}, "", c.Stale
	}
	if d.ctx.Err() != nil {
		return quota.Policy{}, quota.Book{}, quota.Hold{}, "", c.Unavailable
	}
	policy := canonical
	policy.Override = maps.Clone(canonical.Override)
	policy.TTL = maps.Clone(canonical.TTL)
	d.pending = &quotaReservation{actor: original, hold: hold, policy: policy, version: locked.Version}
	return canonical, locked, hold, event, nil
}

func (d *quotaDomain) WriteReservation(a c.Actor, expected uint64, next quota.Book) error {
	if d == nil {
		return c.Unavailable
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	pending := d.pending
	d.pending = nil
	if err := d.authorize(a); err != nil {
		return err
	}
	if pending == nil {
		return c.Stale
	}
	if a.Ticket != pending.actor.Ticket || a.At != pending.actor.At || a.Key() != pending.actor.Key() || next.Owner != a.Key() || pending.actor.Authorize() != nil {
		return c.Denied
	}
	if expected != pending.version || next.Version != expected+1 {
		return c.Stale
	}
	if _, err := d.fence.locked(d.ctx, d.tx, a, &pending.policy); err != nil {
		return err
	}
	if d.ctx.Err() != nil {
		return c.Unavailable
	}
	return d.ledger().Reserve(a, pending.policy, pending.hold, expected, next)
}

func (d *quotaDomain) ReadHold(a c.Actor, id string) (quota.Hold, error) {
	if err := d.authorize(a); err != nil {
		return quota.Hold{}, err
	}
	if err := d.fence.check(d.ctx, d.tx, a); err != nil {
		return quota.Hold{}, err
	}
	hold, err := d.ledger().ReadHold(a, id)
	if err != nil {
		return quota.Hold{}, err
	}
	if err := d.authorize(a); err != nil {
		return quota.Hold{}, err
	}
	if hold.Owner != a.Key() {
		return quota.Hold{}, c.Denied
	}
	if hold.ID != id || !hold.Until.After(a.At) {
		return quota.Hold{}, c.Stale
	}
	return hold, nil
}

func (d *quotaDomain) Boundary(a c.Actor, in flow.Request) (m3flow.Boundary, error) {
	if err := d.authorize(a); err != nil {
		return m3flow.Boundary{}, err
	}
	b, err := d.DomainHost.Boundary(a, in)
	if err != nil {
		return m3flow.Boundary{}, err
	}
	if d.ctx.Err() != nil {
		return m3flow.Boundary{}, c.Unavailable
	}
	canonical, err := d.fence.locked(d.ctx, d.tx, a, &b.Limits)
	if err != nil {
		return m3flow.Boundary{}, err
	}
	if d.ctx.Err() != nil {
		return m3flow.Boundary{}, c.Unavailable
	}
	b.Limits = canonical
	return b, nil
}

func (d *quotaDomain) ResolveRetention(a c.Actor, id string) (profile.Directory, c.Room, r.Policy, uint64, r.Period, string, error) {
	var empty profile.Directory
	if err := d.authorize(a); err != nil {
		return empty, c.Room{}, r.Policy{}, 0, r.Period{}, "", err
	}
	dir, room, prev, latest, cap, event, err := d.DomainHost.ResolveRetention(a, id)
	if err != nil {
		return empty, c.Room{}, r.Policy{}, 0, r.Period{}, "", err
	}
	if d.ctx.Err() != nil {
		return empty, c.Room{}, r.Policy{}, 0, r.Period{}, "", c.Unavailable
	}
	if id == "" || room.ID != id || (prev.Room != "" || prev.Version != 0) && prev.Room != id || !dir.Live(a.Key()) || event == "" {
		return empty, c.Room{}, r.Policy{}, 0, r.Period{}, "", c.Denied
	}
	canonical, err := d.fence.locked(d.ctx, d.tx, a, nil)
	if err != nil {
		return empty, c.Room{}, r.Policy{}, 0, r.Period{}, "", err
	}
	bound, ok := canonical.TTL["message"]
	if !ok {
		return empty, c.Room{}, r.Policy{}, 0, r.Period{}, "", c.Unavailable
	}
	if _, err := bound.End(a.At); err != nil {
		return empty, c.Room{}, r.Policy{}, 0, r.Period{}, "", err
	}
	if cap != bound {
		return empty, c.Room{}, r.Policy{}, 0, r.Period{}, "", c.Denied
	}
	if d.ctx.Err() != nil {
		return empty, c.Room{}, r.Policy{}, 0, r.Period{}, "", c.Unavailable
	}
	return dir, room, prev, latest, bound, event, nil
}
