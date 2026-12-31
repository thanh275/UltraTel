package m3flow

import (
	"context"
	"database/sql"

	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
	p "ultratel.local/chat/internal/profile"
)

// ProfileSnapshot locks both live accounts, their relationship and privacy
// settings in the supplied transaction through commit.
type ProfileSnapshot func(context.Context, *sql.Tx, c.Actor, c.Key) (p.Directory, error)

// ReadProfile is for trusted internal A3 callers with an authenticated ticket.
func (api M2API) ReadProfile(ctx context.Context, t devices.Ticket, target c.Key, load ProfileSnapshot) (map[string]any, error) {
	if nilObjectDependency(ctx) || ctx.Err() != nil || nilObjectDependency(api.DB) || nilObjectDependency(api.Authority) || nilObjectDependency(load) {
		return nil, c.Unavailable
	}
	if !target.Valid() {
		return nil, c.Invalid
	}
	tx, err := api.DB.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return nil, c.Unavailable
	}
	defer tx.Rollback()

	lock := func() (c.Actor, error) {
		a, err := api.Authority.LockActor(ctx, tx, t)
		if ctx.Err() != nil {
			return c.Actor{}, c.Unavailable
		}
		if err != nil {
			return c.Actor{}, searchWindowError(err)
		}
		if a.Ticket != t || !validSession(a) {
			return c.Actor{}, c.Denied
		}
		return a, nil
	}
	a, err := lock()
	if err != nil {
		return nil, err
	}
	d, err := load(ctx, tx, a, target)
	if ctx.Err() != nil {
		return nil, c.Unavailable
	}
	if err != nil {
		return nil, searchWindowError(err)
	}
	if d.People == nil {
		return nil, c.Unavailable
	}
	for key, person := range d.People {
		if !key.Valid() || person.Key != key {
			return nil, c.Unavailable
		}
	}
	if !d.Live(a.Key()) || !d.Live(target) {
		return nil, c.Denied
	}
	final, err := lock()
	if err != nil {
		return nil, err
	}
	if final.Key() != a.Key() {
		return nil, c.Denied
	}
	if final.At.Before(a.At) {
		return nil, c.Unavailable
	}
	out, err := d.ViewProfile(final, target)
	if err != nil {
		return nil, searchWindowError(err)
	}
	if ctx.Err() != nil || tx.Commit() != nil || ctx.Err() != nil {
		return nil, c.Unavailable
	}
	return out, nil
}
