package m3flow

import (
	"context"
	"database/sql"

	c "ultratel.local/chat/internal/chatcore"
	flow "ultratel.local/chat/internal/chatflow"
	"ultratel.local/chat/internal/devices"
	p "ultratel.local/chat/internal/profile"
)

// InboxSource loads an authoritative viewer-specific snapshot in the supplied
// transaction and locks membership, current room rows, messages, permissions
// and the directory through commit. An empty snapshot requires a non-nil slice.
type InboxSource func(context.Context, *sql.Tx, c.Actor, flow.InboxReadRequest) (p.Directory, []flow.RowState, error)

// ReadInboxWindow serves a verified internal caller.
func (api M2API) ReadInboxWindow(ctx context.Context, t devices.Ticket, req flow.InboxReadRequest, source InboxSource) (flow.InboxReadResponse, error) {
	var empty flow.InboxReadResponse
	if ctx == nil || ctx.Err() != nil || api.DB == nil || source == nil || nilObjectDependency(api.Authority) {
		return empty, c.Unavailable
	}
	switch req.Operation {
	case flow.LoadInboxOp:
		if req.Room != "" || req.Limit < 1 || req.Limit > 100 {
			return empty, c.Invalid
		}
	case flow.PeekConversationOp:
		if req.Room == "" || req.After != "" || req.Limit != 0 {
			return empty, c.Invalid
		}
	default:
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
	d, states, err := source(ctx, tx, a, req)
	if ctx.Err() != nil {
		return empty, c.Unavailable
	}
	if err != nil {
		return empty, searchWindowError(err)
	}
	if states == nil {
		return empty, c.Unavailable
	}
	seen := make(map[string]bool, len(states))
	for _, state := range states {
		id := state.Source.Room.ID
		if id == "" || seen[id] {
			return empty, c.Unavailable
		}
		seen[id] = true
	}
	if _, err := flow.ReadInbox(a, d, states, req); err != nil {
		return empty, searchWindowError(err)
	}
	final, err := lock()
	if err != nil {
		return empty, err
	}
	if final.Key() != a.Key() {
		return empty, c.Denied
	}
	if final.At.Before(a.At) {
		return empty, c.Unavailable
	}
	out, err := flow.ReadInbox(final, d, states, req)
	if err != nil {
		return empty, searchWindowError(err)
	}
	if ctx.Err() != nil || tx.Commit() != nil || ctx.Err() != nil {
		return empty, c.Unavailable
	}
	return out, nil
}
