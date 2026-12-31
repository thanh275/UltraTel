package m3flow

import (
	"context"
	"database/sql"
	"reflect"

	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
	m "ultratel.local/chat/internal/messages"
	p "ultratel.local/chat/internal/profile"
	sy "ultratel.local/chat/internal/sync"
)

// SQLHistoryThread binds an already authenticated, resolved continuation.
// It is for histories only. Headers still require their own title and avatar.
func SQLHistoryThread(open OpenDomain, cur *sy.Cursor, limit int, search bool) ThreadSnapshot {
	var cursor sy.Cursor
	continued := cur != nil
	if continued {
		cursor = *cur
	}
	return func(ctx context.Context, tx *sql.Tx, a c.Actor, id string) (p.Directory, c.Room, string, string, []m.Message, error) {
		fail := func(err error) (p.Directory, c.Room, string, string, []m.Message, error) {
			return p.Directory{}, c.Room{}, "", "", nil, messageHostError(err)
		}
		if nilObjectDependency(ctx) || ctx.Err() != nil || tx == nil || open == nil {
			return fail(c.Unavailable)
		}
		if limit < 1 || limit > 100 || !historyID.MatchString(id) {
			return fail(c.Invalid)
		}
		if !validSession(a) {
			return fail(c.Denied)
		}
		host, err := open(ctx, tx)
		if err != nil {
			return fail(err)
		}
		if nilObjectDependency(host) || ctx.Err() != nil {
			return fail(c.Unavailable)
		}
		room, err := host.Room(a, id)
		if err != nil {
			return fail(err)
		}
		if room.ID != id || room.Check(a) != nil {
			return fail(c.Denied)
		}
		// Q117 / N1 handles official notices exclusively through ReadOfficialFeed.
		// A valid seat must never turn a reference-only feed into a content API.
		if room.Kind == c.Official {
			return fail(c.Denied)
		}
		if continued && (cursor.Viewer != a.Key() || cursor.Device != a.Ticket.Scope.Device ||
			cursor.Session != a.Ticket.Session || cursor.Epoch != a.Ticket.Epoch || cursor.Room != id ||
			cursor.RoomVersion != room.Version || cursor.Search != search || cursor.Before == 0) {
			return fail(c.Stale)
		}
		directory, preview, err := host.MessageDirectory(a, room)
		if err != nil {
			return fail(err)
		}
		if preview || !directory.Live(a.Key()) || ctx.Err() != nil {
			return fail(c.Denied)
		}
		items, err := (m.MessageRows{Ctx: ctx, Tx: tx}).LockPage(a, room, cursor.Before, limit)
		if err != nil {
			return fail(err)
		}
		if items == nil || ctx.Err() != nil {
			return fail(c.Unavailable)
		}
		return directory, room, "", "", items, nil
	}
}

// A row can expire between the initial candidate scan and readThread's
// final actor check. Reject changed page boundaries rather than allowing an
// older supplemental quote to move into a gap or losing a continuation.
func (api M2API) readSQLHistory(ctx context.Context, t devices.Ticket, in HistoryInput, open OpenDomain, cur *sy.Cursor) (sy.Window, error) {
	if cur != nil {
		copy := *cur
		cur = &copy
	}
	source := SQLHistoryThread(open, cur, in.Limit, in.Search)
	var initial sy.Window
	load := func(ctx context.Context, tx *sql.Tx, a c.Actor, id string) (p.Directory, c.Room, string, string, []m.Message, error) {
		d, r, title, icon, items, err := source(ctx, tx, a, id)
		if err == nil {
			page := sy.Page
			if in.Search {
				page = sy.SearchPage
			}
			initial, err = page(a, d, r, items, cur, in.Limit)
		}
		return d, r, title, icon, items, err
	}
	result, err := api.ReadHistory(ctx, t, in.Room, load, cur, in.Limit, in.Search)
	if err != nil {
		return sy.Window{}, err
	}
	if !reflect.DeepEqual(initial, result) {
		return sy.Window{}, c.Stale
	}
	return result, nil
}
