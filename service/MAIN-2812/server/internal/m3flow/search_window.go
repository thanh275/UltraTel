package m3flow

import (
	"context"
	"database/sql"

	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
	m "ultratel.local/chat/internal/messages"
	p "ultratel.local/chat/internal/profile"
	sy "ultratel.local/chat/internal/sync"
)

// SearchCatalog loads a complete canonical snapshot in the supplied transaction
// and locks all ACLs and the catalog version through commit.
type SearchCatalog func(context.Context, *sql.Tx, c.Actor) (p.Directory, uint64, map[string]c.Room, map[string][]m.Message, error)

func searchWindowError(err error) error {
	switch err {
	case c.Invalid, c.Denied, c.Stale:
		return err
	default:
		return c.Unavailable
	}
}

func (api M2API) SearchWindow(ctx context.Context, t devices.Ticket, load SearchCatalog, cur *sy.GlobalCursor, limit int) (sy.GlobalWindow, error) {
	var empty sy.GlobalWindow
	if ctx == nil || ctx.Err() != nil || api.DB == nil || load == nil || nilObjectDependency(api.Authority) {
		return empty, c.Unavailable
	}
	if limit < 1 || limit > 100 {
		return empty, c.Invalid
	}
	tx, err := api.DB.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return empty, c.Unavailable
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
		return empty, err
	}
	d, catalog, rooms, items, err := load(ctx, tx, a)
	if ctx.Err() != nil {
		return empty, c.Unavailable
	}
	if err != nil {
		return empty, searchWindowError(err)
	}
	if catalog == 0 || rooms == nil || items == nil {
		return empty, c.Unavailable
	}
	for id, room := range rooms {
		if id == "" || room.ID != id {
			return empty, c.Unavailable
		}
	}
	for id, messages := range items {
		if _, ok := rooms[id]; !ok {
			return empty, c.Unavailable
		}
		for _, msg := range messages {
			if msg.Room != id {
				return empty, c.Unavailable
			}
		}
	}
	if _, err := sy.SearchAll(a, d, catalog, rooms, items, cur, limit); err != nil {
		return empty, searchWindowError(err)
	}
	final, err := lock()
	if err != nil {
		return empty, err
	}
	if final.At.Before(a.At) {
		return empty, c.Unavailable
	}
	out, err := sy.SearchAll(final, d, catalog, rooms, items, cur, limit)
	if err != nil {
		return empty, searchWindowError(err)
	}
	if ctx.Err() != nil || tx.Commit() != nil || ctx.Err() != nil {
		return empty, c.Unavailable
	}
	return out, nil
}
