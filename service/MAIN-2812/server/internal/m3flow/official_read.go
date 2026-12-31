package m3flow

import (
	"context"
	"database/sql"

	"ultratel.local/chat/internal/alerts"
	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
)

// OfficialSnapshot resolves the opaque cursor for the actor and exact device,
// locking the authorized feed, up to 100 ordered IDs and current seen state
// in the supplied transaction through commit.
type OfficialSnapshot func(context.Context, *sql.Tx, c.Actor, string) (alerts.TrustedFeed, []string, map[string]bool, error)

// ReadOfficialFeed is for trusted internal A3 callers with an authenticated ticket.
func (api M2API) ReadOfficialFeed(ctx context.Context, t devices.Ticket, cursor string, load OfficialSnapshot) ([]string, error) {
	if nilObjectDependency(ctx) || ctx.Err() != nil || nilObjectDependency(api.DB) || nilObjectDependency(api.Authority) || nilObjectDependency(load) {
		return nil, c.Unavailable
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
	source, ids, seen, err := load(ctx, tx, a, cursor)
	if ctx.Err() != nil {
		return nil, c.Unavailable
	}
	if err != nil {
		return nil, searchWindowError(err)
	}
	if nilObjectDependency(source) || ids == nil || seen == nil || len(ids) > 100 {
		return nil, c.Unavailable
	}
	for _, id := range ids {
		if id == "" {
			return nil, c.Unavailable
		}
	}
	checked := make(map[string]bool, len(ids))
	refs := make(map[string]bool, len(ids))
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		if checked[id] {
			continue
		}
		checked[id] = true
		n, visible, err := alerts.Official(a, source, id, seen)
		if ctx.Err() != nil {
			return nil, c.Unavailable
		}
		if err != nil {
			return nil, searchWindowError(err)
		}
		if visible && !refs[n.BodyRef] {
			refs[n.BodyRef] = true
			out = append(out, n.BodyRef)
		}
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
	if ctx.Err() != nil || tx.Commit() != nil || ctx.Err() != nil {
		return nil, c.Unavailable
	}
	return out, nil
}
