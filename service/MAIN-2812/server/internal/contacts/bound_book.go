package contacts

import (
	"context"
	"database/sql"
	"slices"
	"strings"

	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
	p "ultratel.local/chat/internal/profile"
)

// BookHost performs all operations in the supplied transaction. LoadBookForUpdate
// holds the book and directory locks through CompareWriteBook and replacement.
type BookHost interface {
	LoadBookForUpdate(context.Context, *sql.Tx, c.Actor) (Book, p.Directory, error)
	OSPermission(context.Context, *sql.Tx, c.Actor) (bool, error)
	MatchNumbers(context.Context, *sql.Tx, c.Actor, []string) (map[string]c.Key, error)
	ExactSelector(context.Context, *sql.Tx, c.Actor, Selector) (c.Key, p.Directory, error)
	CompareWriteBook(context.Context, *sql.Tx, c.Actor, uint64, Book, p.Directory) error
	// An empty Numbers list removes all subscriptions for the owner.
	ReplaceSubscriptions(context.Context, *sql.Tx, c.Actor, Subscription) error
}

type BookUnit struct {
	ctx       context.Context
	tx        *sql.Tx
	host      BookHost
	ticket    devices.Ticket
	old       Consent
	directory p.Directory
	numbers   []string
	loaded    bool
	written   bool
}

func NewBookUnit(ctx context.Context, tx *sql.Tx, host BookHost) (*BookUnit, error) {
	if ctx == nil || ctx.Err() != nil || tx == nil || host == nil {
		return nil, c.Unavailable
	}
	return &BookUnit{ctx: ctx, tx: tx, host: host}, nil
}

func (u *BookUnit) check(a c.Actor) error {
	if u == nil || u.ctx == nil || u.ctx.Err() != nil || u.tx == nil || u.host == nil {
		return c.Unavailable
	}
	if a.Authorize() != nil || u.loaded && (a.Ticket != u.ticket || a.Key() != u.old.Owner) {
		return c.Denied
	}
	if u.written {
		return c.Stale
	}
	return nil
}

func (u *BookUnit) result(err error) error {
	if u.ctx.Err() != nil {
		return c.Unavailable
	}
	switch err {
	case nil, c.Denied, c.Stale, c.Invalid, c.Unavailable:
		return err
	default:
		return c.Unavailable
	}
}

func (u *BookUnit) permission(a c.Actor) error {
	if u.ctx.Err() != nil {
		return c.Unavailable
	}
	allowed, err := u.host.OSPermission(u.ctx, u.tx, a)
	if err = u.result(err); err != nil {
		return err
	}
	if !allowed {
		return c.Denied
	}
	return nil
}

func syncEligible(v Consent) bool {
	return v.Enabled && v.Asked && !v.AfterRestart && v.Version != 0
}

func (u *BookUnit) AddressBook(a c.Actor, numbers []string) (Book, p.Directory, map[string]c.Key, error) {
	if err := u.check(a); err != nil {
		return Book{}, p.Directory{}, nil, err
	}
	if u.loaded {
		return Book{}, p.Directory{}, nil, c.Stale
	}
	b, d, err := u.host.LoadBookForUpdate(u.ctx, u.tx, a)
	if err = u.result(err); err != nil {
		return Book{}, p.Directory{}, nil, err
	}
	if b.Consent.Owner != a.Key() || !d.Live(a.Key()) {
		return Book{}, p.Directory{}, nil, c.Denied
	}
	var owners map[string]c.Key
	requested := slices.Clone(numbers)
	if len(requested) != 0 {
		if !syncEligible(b.Consent) {
			return Book{}, p.Directory{}, nil, c.Denied
		}
		for _, number := range requested {
			if number == "" || strings.TrimSpace(number) != number {
				return Book{}, p.Directory{}, nil, c.Invalid
			}
		}
		slices.Sort(requested)
		requested = slices.Compact(requested)
		if err = u.permission(a); err != nil {
			return Book{}, p.Directory{}, nil, err
		}
		owners, err = u.host.MatchNumbers(u.ctx, u.tx, a, slices.Clone(requested))
		if err = u.result(err); err != nil {
			return Book{}, p.Directory{}, nil, err
		}
	}
	u.ticket, u.old, u.directory = a.Ticket, b.Consent, d
	u.numbers, u.loaded = requested, true
	return b, d, owners, nil
}

func (u *BookUnit) Selector(a c.Actor, s Selector) (c.Key, p.Directory, error) {
	if err := u.check(a); err != nil {
		return c.Key{}, p.Directory{}, err
	}
	k, d, err := u.host.ExactSelector(u.ctx, u.tx, a, s)
	if err = u.result(err); err != nil {
		return c.Key{}, p.Directory{}, err
	}
	if !k.Valid() || !d.Live(a.Key()) || !d.Live(k) {
		return c.Key{}, p.Directory{}, c.Denied
	}
	if _, err = ResolveContact(a, d, k, s); err != nil {
		return c.Key{}, p.Directory{}, u.result(err)
	}
	return k, d, nil
}

func (u *BookUnit) WriteBook(a c.Actor, next Book, sub *Subscription) error {
	if err := u.check(a); err != nil {
		return err
	}
	if !u.loaded {
		return c.Stale
	}
	u.written = true
	v := next.Consent
	if v.Owner != u.old.Owner || !u.directory.Live(a.Key()) {
		return c.Denied
	}
	changed := v != u.old
	if changed {
		version, err := c.Next(u.old.Version)
		if err != nil || v.Version != version {
			return c.Stale
		}
		if !v.Asked || v.Enabled && v.AfterRestart || !v.Enabled && v.AfterRestart != u.old.AfterRestart {
			return c.Denied
		}
	}
	replacement := Subscription{Owner: v.Owner, Version: v.Version, Numbers: []string{}}
	if sub != nil {
		if changed || sub.Owner != v.Owner || sub.Version != v.Version || !syncEligible(v) {
			return c.Denied
		}
		if !slices.Equal(sub.Numbers, u.numbers) {
			return c.Invalid
		}
		replacement.Numbers = append(replacement.Numbers, u.numbers...)
	}
	if sub != nil || changed && v.Enabled {
		if err := u.permission(a); err != nil {
			return err
		}
	}
	d, err := PublishEdges(u.directory, next)
	if err != nil {
		return u.result(err)
	}
	if u.ctx.Err() != nil {
		return c.Unavailable
	}
	if err = u.result(u.host.CompareWriteBook(u.ctx, u.tx, a, u.old.Version, next, d)); err != nil {
		return err
	}
	if sub != nil || changed || !v.Enabled {
		return u.result(u.host.ReplaceSubscriptions(u.ctx, u.tx, a, replacement))
	}
	return u.result(nil)
}
