package control

import (
	"context"
	"database/sql"
	"reflect"

	"ultratel.local/chat/internal/identity"
)

// EditRows implements the trusted server-side persistence contract of EditAdapter.
// LockEdit must claim the unique operation, reject replay, authenticate the actor
// and lock an isolated, immutable snapshot with exactly one phase. Bind all
// single-use proof and authority callbacks to this context and transaction,
// including fresh unlock-only PIN checks, consuming OTP verification, challenge
// uniqueness, budget reservations and enrollment validation.
// SaveEdit must conditionally persist exactly the selected effect, checking all
// flow, owner, registry, device, session and enrollment revisions and rotations.
// Include proof consumption, reservations, deduplication and event/outbox writes
// under the same locks and transaction. Return the final CAS affected-row count.
// Never retain callbacks, perform network delivery, retry or end the transaction.
type EditRows interface {
	LockEdit(context.Context, *sql.Tx, string) (EditInput, error)
	SaveEdit(context.Context, *sql.Tx, string, EditWrite) (int64, error)
}

type sqlEditAdapter struct {
	ctx   context.Context
	db    *sql.DB
	store EditRows
	used  bool
}

// The host wraps these rows and can reject a capability after Lock returns.
// Carry teardown through the wrappers, including every early return and panic.
type editRunKey struct{}
type editRun struct {
	rows *SQLEditRows
	turn *editTurn
}

func editContext(ctx context.Context) (context.Context, *editRun) {
	run := &editRun{}
	return context.WithValue(ctx, editRunKey{}, run), run
}
func (run *editRun) release() {
	if t := run.turn; t != nil {
		if t.rotation != nil {
			*t.rotation = editRotation{}
		}
		if run.rows.turn == t {
			run.rows.turn = nil
		}
		*t = editTurn{}
		*run = editRun{}
	}
}

func (run *editRun) commit(ctx context.Context, tx *sql.Tx) error {
	// The host may have waited after Save or Journal. Sample SQL time again
	// before handing off to the deferred deadline trigger. A late response
	// is ambiguous and must never be retried.
	t := run.turn
	if t != nil && (t.tx != tx || !t.finished || t.fresh(ctx) != nil) {
		return identity.Unavailable
	}
	if ctx.Err() != nil || tx.Commit() != nil || ctx.Err() != nil || t != nil && !t.timely() {
		return identity.Unavailable
	}
	return nil
}

func missingEditValue(x interface{}) bool {
	v := reflect.ValueOf(x)
	switch v.Kind() {
	case reflect.Invalid:
		return true
	case reflect.Chan, reflect.Func, reflect.Map, reflect.Ptr, reflect.Slice, reflect.Interface:
		return v.IsNil()
	}
	return false
}

// RunAccountEdit runs one trusted operation without retrying an ambiguous commit.
func RunAccountEdit(ctx context.Context, db *sql.DB, store EditRows, operationID string) error {
	if missingEditValue(ctx) || db == nil || missingEditValue(store) || ctx.Err() != nil {
		return identity.Unavailable
	}
	return AccountEdit(&sqlEditAdapter{ctx: ctx, db: db, store: store}, operationID)
}

func (a *sqlEditAdapter) TransactEdit(operationID string, apply func(EditInput) (EditWrite, error)) error {
	if a == nil || a.used || apply == nil || operationID == "" {
		return identity.Unavailable
	}
	a.used = true
	ctx := a.ctx
	tx, err := a.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return identity.Unavailable
	}
	defer tx.Rollback()
	ctx, run := editContext(ctx)
	defer run.release()

	x, err := a.store.LockEdit(ctx, tx, operationID)
	if err != nil || ctx.Err() != nil || (x.Begin == nil) == (x.Finish == nil) {
		return identity.Unavailable
	}
	if b := x.Begin; b != nil {
		if b.FreshUnlockPIN == nil || missingEditValue(b.Budget) {
			return identity.Unavailable
		}
	} else if missingEditValue(x.Finish.OTP) ||
		((x.Request.Purpose == identity.OpenPIN || x.Request.Purpose == identity.ErasePIN) && missingEditValue(x.Finish.Enrollment)) {
		return identity.Unavailable
	}

	w, err := apply(x)
	if ctx.Err() != nil {
		return identity.Unavailable
	}
	if err != nil {
		switch err {
		case identity.Denied, identity.Expired, identity.Limited, identity.Stale, identity.Unavailable:
			return err
		default:
			return identity.Unavailable
		}
	}
	if x.Begin != nil {
		if w.Create == nil || w.Queue == nil || w.Attempt != nil || w.Commit != nil ||
			w.Create.Scope != w.Queue.Scope || w.Create.Scope.ChallengeID == "" ||
			w.Create.Scope.ChallengeID != x.Begin.ChallengeID {
			return identity.Unavailable
		}
	} else if w.Create != nil || w.Queue != nil || (w.Attempt == nil) == (w.Commit == nil) {
		return identity.Unavailable
	}

	// A wrong OTP produces a successful attempt write. AccountEdit reports
	// denial only after this transaction has committed the decrement.
	n, err := a.store.SaveEdit(ctx, tx, operationID, w)
	if err != nil || n != 1 || ctx.Err() != nil {
		return identity.Unavailable
	}
	if run.commit(ctx, tx) != nil {
		return identity.Unavailable
	}
	return nil
}
