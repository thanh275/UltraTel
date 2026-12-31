package m3flow

import (
	"context"
	"database/sql"

	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
	g "ultratel.local/chat/internal/groups"
	p "ultratel.local/chat/internal/profile"
)

// GroupSnapshot locks the canonical directory, group and requested event
// through commit. Sequence zero requests a preview without an event.
type GroupSnapshot func(context.Context, *sql.Tx, c.Actor, string, uint64) (p.Directory, g.Group, g.Event, error)

func (api M2API) readGroupSnapshot(ctx context.Context, t devices.Ticket, room string, seq uint64, load GroupSnapshot, project func(c.Actor, p.Directory, g.Group, g.Event) error) error {
	if nilObjectDependency(ctx) || ctx.Err() != nil || nilObjectDependency(api.DB) || nilObjectDependency(api.Authority) || nilObjectDependency(load) || project == nil {
		return c.Unavailable
	}
	if room == "" {
		return c.Invalid
	}
	tx, err := api.DB.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return c.Unavailable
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
		return err
	}
	d, group, event, err := load(ctx, tx, a, room, seq)
	if ctx.Err() != nil {
		return c.Unavailable
	}
	if err != nil {
		return searchWindowError(err)
	}
	if group.ID != room || d.People == nil {
		return c.Unavailable
	}
	for key, person := range d.People {
		if !key.Valid() || person.Key != key {
			return c.Unavailable
		}
	}
	if !d.Live(a.Key()) {
		return c.Denied
	}
	if seq != 0 && (event.GroupID != room || event.Seq != seq) {
		return c.Unavailable
	}
	final, err := lock()
	if err != nil {
		return err
	}
	if final.Key() != a.Key() {
		return c.Denied
	}
	if final.At.Before(a.At) {
		return c.Unavailable
	}
	if err := project(final, d, group, event); err != nil {
		return searchWindowError(err)
	}
	if ctx.Err() != nil || tx.Commit() != nil || ctx.Err() != nil {
		return c.Unavailable
	}
	return nil
}

func (api M2API) PreviewGroup(ctx context.Context, t devices.Ticket, room, invitation string, load GroupSnapshot) (g.Card, error) {
	if room == "" || invitation == "" {
		return g.Card{}, c.Invalid
	}
	var out g.Card
	err := api.readGroupSnapshot(ctx, t, room, 0, load, func(a c.Actor, _ p.Directory, group g.Group, _ g.Event) error {
		card, err := g.Preview(a, group, invitation)
		if err != nil {
			return err
		}
		if card.Version == 0 || card.Version > (1<<53)-1 || card.Profile == "" {
			return c.Unavailable
		}
		out = card
		return nil
	})
	if err != nil {
		return g.Card{}, err
	}
	return out, nil
}

func (api M2API) ReadGroupLine(ctx context.Context, t devices.Ticket, room string, seq uint64, load GroupSnapshot) (g.SystemLine, error) {
	if room == "" || seq == 0 {
		return g.SystemLine{}, c.Invalid
	}
	var out g.SystemLine
	err := api.readGroupSnapshot(ctx, t, room, seq, load, func(a c.Actor, d p.Directory, group g.Group, event g.Event) error {
		var err error
		out, err = group.ProjectEvent(a, d, event)
		return err
	})
	if err != nil {
		return g.SystemLine{}, err
	}
	return out, nil
}
