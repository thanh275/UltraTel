package m3flow

import (
	"context"
	"database/sql"
	"sync"

	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
	s "ultratel.local/chat/internal/storage"
)

// GuardFinish verifies the trusted host's exact upload before SQL. The caller's
// OpenTransfer must still resolve the exact r.Inventory token to trusted private
// bucket evidence before SQL and lock the upload in LoadTransfer. Never trust
// client evidence or perform bucket I/O inside the transaction.
func GuardFinish(ctx context.Context, t devices.Ticket, r TransferRequest, a c.Actor, room c.Room, obj s.Object, gateway *s.PrivateGateway, open OpenTransfer) (OpenTransfer, error) {
	if nilObjectDependency(ctx) || ctx.Err() != nil || gateway == nil || open == nil {
		return nil, c.Unavailable
	}
	if a.Ticket != t || !validSession(a) {
		return nil, c.Denied
	}
	if !r.valid() || r.Op != "finishObject" {
		return nil, c.Invalid
	}
	if obj.ID != r.Object || obj.Owner != a.Key() || obj.Room != room.ID {
		return nil, c.Stale
	}
	verified, err := gateway.StageComplete(a, room, obj)
	if ctx.Err() != nil {
		return nil, c.Unavailable
	}
	if err != nil {
		return nil, messageHostError(err)
	}
	if !verified.Ready || verified.Version == "" {
		return nil, c.Stale
	}
	return func(call context.Context, tx *sql.Tx, request TransferRequest) (TransferTx, error) {
		if nilObjectDependency(call) || ctx.Err() != nil || call.Err() != nil || tx == nil {
			return nil, c.Unavailable
		}
		if request != r {
			return nil, c.Stale
		}
		store, err := open(call, tx, request)
		if ctx.Err() != nil || call.Err() != nil {
			return nil, c.Unavailable
		}
		if err != nil {
			return nil, messageHostError(err)
		}
		if nilObjectDependency(store) {
			return nil, c.Unavailable
		}
		return &finishGuardTx{ctx: ctx, call: call, ticket: t, request: r, original: obj, verified: verified, store: store}, nil
	}, nil
}

type finishGuardTx struct {
	mu       sync.Mutex
	ctx      context.Context
	call     context.Context
	ticket   devices.Ticket
	request  TransferRequest
	original s.Object
	verified s.Object
	store    TransferTx
	loaded   bool
	used     bool
}

func (g *finishGuardTx) active() bool {
	return !nilObjectDependency(g.ctx) && !nilObjectDependency(g.call) &&
		g.ctx.Err() == nil && g.call.Err() == nil && !nilObjectDependency(g.store)
}

func (g *finishGuardTx) LoadTransfer(a c.Actor, cmd c.Command) (UploadState, error) {
	if g == nil {
		return UploadState{}, c.Unavailable
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.active() || g.used {
		return UploadState{}, c.Unavailable
	}
	g.used = true
	if a.Ticket != g.ticket || !validSession(a) {
		return UploadState{}, c.Denied
	}
	want, err := g.request.Command(g.ticket, cmd.ID)
	if err != nil || cmd != want {
		return UploadState{}, c.Stale
	}
	x, err := g.store.LoadTransfer(a, cmd)
	if !g.active() {
		return UploadState{}, c.Unavailable
	}
	if err != nil {
		return UploadState{}, messageHostError(err)
	}
	if x.Media.Object != g.original || !g.request.matches(a, x) || x.Evidence.Version != g.verified.Version {
		return UploadState{}, c.Stale
	}
	g.loaded = true
	return x, nil
}

func (g *finishGuardTx) WriteTransfer(out Transfer) error {
	if g == nil {
		return c.Unavailable
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.active() || !g.loaded {
		return c.Unavailable
	}
	g.loaded = false
	if out.Object != g.verified {
		return c.Stale
	}
	err := g.store.WriteTransfer(out)
	if !g.active() {
		return c.Unavailable
	}
	return messageHostError(err)
}
