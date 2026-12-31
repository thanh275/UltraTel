package identity

import (
	"context"
	"database/sql"
)

// LinkRows is trusted server-only storage. LockLink must uniquely claim the
// operation, reject replay and lock the authenticated immutable request, QR,
// target and caller sessions, current owner and phone authorization. It must
// supply canonical time and bind Phones to the same context, transaction and
// locks. All proofs, authority calls, deduplication, reservations, writes and
// event/outbox records must use that transaction under those locks.
// SaveLink must atomically CAS the exact returned QR state and optional PIN
// flow against the locked version and report the affected row count. Neither
// method may issue a session, perform network calls, deliver events, retry,
// finish the transaction or retain transaction-bound values after use.
type LinkRows interface {
	LockLink(context.Context, *sql.Tx, string) (LockedLink, error)
	SaveLink(context.Context, *sql.Tx, string, LinkState, *Flow) (int64, error)
}

// linkSQLAdapter is single-use and bound to one CommitLink invocation.
type linkSQLAdapter struct {
	ctx   context.Context
	db    *sql.DB
	store LinkRows
}

// CommitLink runs one link operation without retrying even an ambiguous commit.
func CommitLink(ctx context.Context, db *sql.DB, store LinkRows, operationID string) error {
	if ctx == nil || db == nil || store == nil || operationID == "" || ctx.Err() != nil {
		return Denied
	}
	return RunLink(linkSQLAdapter{ctx: ctx, db: db, store: store}, operationID)
}

func (a linkSQLAdapter) TransactLink(operationID string, apply func(LockedLink) (LinkState, *Flow, error)) error {
	if a.ctx == nil || a.db == nil || a.store == nil || apply == nil || operationID == "" || a.ctx.Err() != nil {
		return Denied
	}
	tx, err := a.db.BeginTx(a.ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return Denied
	}
	defer tx.Rollback()
	if owner, ok := a.store.(interface{ discardLink(*sql.Tx) }); ok {
		defer owner.discardLink(tx)
	}

	locked, err := a.store.LockLink(a.ctx, tx, operationID)
	if err != nil || a.ctx.Err() != nil {
		return Denied
	}
	state, flow, err := apply(locked)
	if err != nil || a.ctx.Err() != nil || (locked.Action == LinkClaim) != (flow != nil) ||
		state.TargetSession != locked.TargetSession ||
		(flow != nil && !flow.CanEnterPIN(locked.At, locked.Owner, locked.Request.Device)) {
		return Denied
	}
	n, err := a.store.SaveLink(a.ctx, tx, operationID, state, flow)
	if err != nil || n != 1 || a.ctx.Err() != nil {
		return Denied
	}
	if err := tx.Commit(); err != nil {
		return Denied
	}
	return nil
}
