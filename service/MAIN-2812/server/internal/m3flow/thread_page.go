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

// ThreadSnapshot returns the canonical directory, room, group title and avatar,
// and history. It locks history, permissions and membership through commit.
// History reads require a non-nil slice even when the room is empty.
type ThreadSnapshot func(context.Context, *sql.Tx, c.Actor, string) (p.Directory, c.Room, string, string, []m.Message, error)

func (api M2API) readThread(ctx context.Context, t devices.Ticket, room string, load ThreadSnapshot, history bool, project func(c.Actor, p.Directory, c.Room, string, string, []m.Message) error) error {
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
	d, r, title, avatar, rows, err := load(ctx, tx, a, room)
	if ctx.Err() != nil {
		return c.Unavailable
	}
	if err != nil {
		return searchWindowError(err)
	}
	if r.ID != room || r.Members == nil || d.People == nil || history && rows == nil {
		return c.Unavailable
	}
	for key, person := range d.People {
		if !key.Valid() || person.Key != key {
			return c.Unavailable
		}
	}
	if r.Check(a) != nil || !d.Live(a.Key()) {
		return c.Denied
	}
	for _, msg := range rows {
		if msg.Room != room {
			return c.Unavailable
		}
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
	if err := project(final, d, r, title, avatar, rows); err != nil {
		return searchWindowError(err)
	}
	if ctx.Err() != nil || tx.Commit() != nil || ctx.Err() != nil {
		return c.Unavailable
	}
	return nil
}

// ReadChatHeader is for trusted internal A3 callers with an authenticated ticket.
func (api M2API) ReadChatHeader(ctx context.Context, t devices.Ticket, room string, load ThreadSnapshot) (m.Top, error) {
	var out m.Top
	err := api.readThread(ctx, t, room, load, false, func(a c.Actor, d p.Directory, r c.Room, title, avatar string, _ []m.Message) error {
		var err error
		out, err = m.Header(a, d, r, title, avatar)
		return err
	})
	if err != nil {
		return m.Top{}, err
	}
	return out, nil
}

// ReadHistory is for trusted internal A3 callers. Only the trusted host may
// resolve a continuation cursor. Private search accepts no query text.
func (api M2API) ReadHistory(ctx context.Context, t devices.Ticket, room string, load ThreadSnapshot, cur *sy.Cursor, limit int, search bool) (sy.Window, error) {
	if limit < 1 || limit > 100 {
		return sy.Window{}, c.Invalid
	}
	page := sy.Page
	if search {
		page = sy.SearchPage
	}
	var out sy.Window
	err := api.readThread(ctx, t, room, load, true, func(a c.Actor, d p.Directory, r c.Room, _, _ string, rows []m.Message) error {
		var err error
		out, err = page(a, d, r, rows, cur, limit)
		return err
	})
	if err != nil {
		return sy.Window{}, err
	}
	return out, nil
}
