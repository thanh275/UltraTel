package m3flow

import (
	"context"
	"database/sql"

	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
)

// OpenTransfer binds a trusted store to the supplied transaction. For finishObject
// the store must use the exact immutable inventory resolved from the protected
// bucket by r.Inventory before the transaction, matching the locked upload.
// LoadTransfer locks the hold, object and current permissions. WriteTransfer
// persists the state or one-use PUT lease in this transaction without network I/O.
type OpenTransfer func(context.Context, *sql.Tx, TransferRequest) (TransferTx, error)

type transferUnit struct {
	c.Transaction
	ctx     context.Context
	tx      *sql.Tx
	open    OpenTransfer
	request TransferRequest
	command c.Command
	store   TransferTx
	actor   c.Actor
	state   UploadState
}

func (u *transferUnit) LoadTransfer(a c.Actor, cmd c.Command) (UploadState, error) {
	if u.ctx.Err() != nil || u.open == nil {
		return UploadState{}, c.Unavailable
	}
	if cmd != u.command || a.Key() != cmd.Actor {
		return UploadState{}, c.Stale
	}
	open := u.open
	u.open = nil
	store, err := open(u.ctx, u.tx, u.request)
	if err != nil || store == nil || u.ctx.Err() != nil {
		return UploadState{}, c.Unavailable
	}
	x, err := store.LoadTransfer(a, cmd)
	if err != nil {
		return UploadState{}, err
	}
	if u.ctx.Err() != nil {
		return UploadState{}, c.Unavailable
	}
	if !u.request.matches(a, x) {
		return UploadState{}, c.Stale
	}
	u.store, u.actor, u.state = store, a, x
	return x, nil
}

func (u *transferUnit) WriteTransfer(out Transfer) error {
	if u.ctx.Err() != nil || u.store == nil {
		return c.Unavailable
	}
	store := u.store
	u.store = nil
	r, a, x := u.request, u.actor, u.state
	if !r.matches(a, x) || out.Book.Owner != a.Key() {
		return c.Stale
	}
	want := x.Media.Object
	switch r.Op {
	case "signPart":
		p := out.Permit
		until := a.At.Add(x.TTL)
		if want.Expires.Before(until) {
			until = want.Expires
		}
		if p.Method != "PUT" || p.Zone != want.Zone || p.Object != want.ID || p.Version != want.Upload ||
			p.Viewer != a.Key() || p.Session != a.Ticket.Session || p.Epoch != a.Ticket.Epoch ||
			p.Device != a.Ticket.Scope.Device || p.Part != r.Part || p.Bytes != r.Bytes || p.Offset != r.Offset ||
			!p.Until.After(a.At) || !p.Until.Equal(until) || p.Until.After(x.Media.Hold.Until) {
			return c.Stale
		}
	case "finishObject":
		want.Ready = true
		want.Version = x.Evidence.Version
	}
	if out.Object != want {
		return c.Stale
	}
	return store.WriteTransfer(out)
}

func (api M2API) CommitTransfer(ctx context.Context, t devices.Ticket, key string, r TransferRequest, open OpenTransfer) (c.Receipt, error) {
	if ctx == nil || ctx.Err() != nil || api.DB == nil || api.Authority == nil || open == nil {
		return c.Receipt{}, c.Unavailable
	}
	cmd, err := r.Command(t, key)
	if err != nil {
		return c.Receipt{}, c.Invalid
	}
	db := c.SQLAtom{DB: api.DB, Ctx: ctx, Access: api.Authority}
	db.Bind = func(tx *sql.Tx, base c.Transaction) c.Transaction {
		return &transferUnit{Transaction: base, ctx: ctx, tx: tx, open: open, request: r, command: cmd}
	}
	receipt, err := TransferOnce(db, t, cmd)
	if ctx.Err() != nil {
		return c.Receipt{}, c.Unavailable
	}
	if err != nil {
		switch err {
		case c.Invalid, c.Denied, c.Stale:
			return c.Receipt{}, err
		default:
			return c.Receipt{}, c.Unavailable
		}
	}
	if receipt.Command != cmd || receipt.Subject != r.Object || receipt.EventID == "" || receipt.Seq == 0 || receipt.Revision == 0 || receipt.At.IsZero() {
		return c.Receipt{}, c.Stale
	}
	return receipt, nil
}
