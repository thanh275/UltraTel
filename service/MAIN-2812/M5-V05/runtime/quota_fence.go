package m5runtime

import (
	"context"
	"database/sql"
	"maps"
	"time"

	"ultratel.local/chat/internal/admin"
	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/m3flow"
	"ultratel.local/chat/internal/quota"
)

// quotaFence is for the trusted chat supervisor only. Its independently
// restricted connector must allow D1 row locks in the caller's primary
// serializable transaction. An unavailable lookup must deny access without
// weakening separation, issuing grants or falling back to another connection.
type quotaFence struct {
	db          *sql.DB
	catalog     *CatalogTrust
	environment string
}

func (f quotaFence) check(ctx context.Context, tx *sql.Tx, a c.Actor) error {
	if nilChatPort(ctx) || ctx.Err() != nil || tx == nil || f.db == nil ||
		!f.catalog.validAt(time.Now()) || f.environment == "" || f.environment != f.catalog.environment {
		return c.Unavailable
	}
	if a.Ticket.Epoch == 0 || !a.Key().Valid() || a.Authorize() != nil {
		return c.Denied
	}
	return nil
}

func (f quotaFence) locked(ctx context.Context, tx *sql.Tx, a c.Actor, offered *quota.Policy) (quota.Policy, error) {
	if err := f.check(ctx, tx, a); err != nil {
		return quota.Policy{}, err
	}
	s := admin.Service{DB: f.db, Environment: f.environment}
	p, err := s.Quota(ctx, tx, a.Key())
	if err != nil {
		return quota.Policy{}, c.Unavailable
	}
	if err := f.check(ctx, tx, a); err != nil {
		return quota.Policy{}, err
	}
	const maxSafe = 9007199254740991
	k := a.Key()
	limit, present := p.Override[k]
	if p.Revision == 0 || p.Revision > maxSafe || p.Default < 0 || p.Default > maxSafe ||
		limit < 0 || limit > maxSafe || len(p.TTL) != 6 ||
		len(p.Override) > 1 || (len(p.Override) == 1 && !present) {
		return quota.Policy{}, c.Unavailable
	}
	if offered != nil {
		n, ok := offered.Override[k]
		if offered.Revision != p.Revision || offered.Default != p.Default ||
			!maps.Equal(offered.TTL, p.TTL) || ok != present || n != limit {
			return quota.Policy{}, c.Stale
		}
	}
	p.TTL = maps.Clone(p.TTL)
	p.Override = maps.Clone(p.Override)
	return p, nil
}

func (f quotaFence) usage(load m3flow.UsageSnapshot) m3flow.UsageSnapshot {
	if load == nil {
		return nil
	}
	return func(ctx context.Context, tx *sql.Tx, a c.Actor) (quota.Book, quota.Policy, error) {
		if err := f.check(ctx, tx, a); err != nil {
			return quota.Book{}, quota.Policy{}, err
		}
		book, p, err := load(ctx, tx, a)
		if ctx.Err() != nil {
			return quota.Book{}, quota.Policy{}, c.Unavailable
		}
		if err != nil {
			switch err {
			case c.Denied, c.Stale, c.Invalid, c.Unavailable:
				return quota.Book{}, quota.Policy{}, err
			default:
				return quota.Book{}, quota.Policy{}, c.Unavailable
			}
		}
		if book.Owner != a.Key() {
			return quota.Book{}, quota.Policy{}, c.Denied
		}
		if book.Version == 0 {
			return quota.Book{}, quota.Policy{}, c.Unavailable
		}
		canonical, err := f.locked(ctx, tx, a, &p)
		if err != nil {
			return quota.Book{}, quota.Policy{}, err
		}
		locked, err := quota.Ledger{Ctx: ctx, Tx: tx, Environment: f.environment}.Lock(a)
		if err != nil {
			return quota.Book{}, quota.Policy{}, err
		}
		if !quota.SameBook(locked, book) {
			return quota.Book{}, quota.Policy{}, c.Stale
		}
		if err := f.check(ctx, tx, a); err != nil {
			return quota.Book{}, quota.Policy{}, err
		}
		if ctx.Err() != nil {
			return quota.Book{}, quota.Policy{}, c.Unavailable
		}
		return locked, canonical, nil
	}
}
