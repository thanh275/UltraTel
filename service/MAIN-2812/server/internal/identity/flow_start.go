package identity

import (
	"context"
	"database/sql"
	"reflect"
	"time"
)

// LockedFlow is a trusted server snapshot for one authenticated operation.
type LockedFlow struct {
	OperationID         string
	Action              string
	Request             Request
	Owner               Owner
	Current             Flow
	At                  time.Time
	Authorized, Claimed bool
}

// FlowRows is server-only storage. LockFlow must authenticate and uniquely
// claim the exact operation, reject replay and lock the immutable request,
// device, platform, owner generation, purpose, policy and flow version through
// commit. At must come from the database in the supplied transaction.
// SaveFlow must CAS the locked version using the original snapshot, persist
// the new state and journal the receipt or cancellation atomically. Cancellation
// must fence all further OTP, outbox and QR use of the original flow. Both
// methods must use only the supplied context and transaction, without external
// IO, privilege changes, PIN or session grants, retries or transaction completion.
type FlowRows interface {
	LockFlow(context.Context, *sql.Tx, string) (LockedFlow, error)
	SaveFlow(context.Context, *sql.Tx, LockedFlow, Flow) (int64, error)
}

// CommitFlow performs one operation without retrying an ambiguous commit.
func CommitFlow(ctx context.Context, db *sql.DB, store FlowRows, operationID string) error {
	if enrollmentOTPNil(ctx) || db == nil || enrollmentOTPNil(store) || operationID == "" || ctx.Err() != nil {
		return Unavailable
	}
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return Unavailable
	}
	defer tx.Rollback()

	locked, err := store.LockFlow(ctx, tx, operationID)
	if err != nil || ctx.Err() != nil {
		return Unavailable
	}
	r := locked.Request
	if locked.OperationID != operationID || !locked.Authorized || !locked.Claimed || locked.At.IsZero() ||
		r.FlowID == "" || r.Device == "" || r.Until.IsZero() || (!r.Platform.Mobile() && !r.Platform.Desktop()) {
		return Denied
	}

	next := locked.Current
	switch locked.Action {
	case "startAuth":
		if !reflect.ValueOf(next).IsZero() {
			return Denied
		}
		next, err = Start(locked.At, r, locked.Owner)
		if err != nil {
			return Denied
		}
	case "cancelAuth":
		// Expiry does not prevent cancellation of an uncommitted flow.
		if next.req != r || next.owner != locked.Owner || !next.MatchesDevice(r.Device, r.Platform) {
			return Denied
		}
		switch next.Step() {
		case SMS, Mail, Profile, Pending, PIN, Edit:
		default:
			return Denied
		}
		switch r.Purpose {
		case Signup:
			if !r.Platform.Mobile() || r.PhoneRef == "" || locked.Owner != (Owner{}) {
				return Denied
			}
		case Login, Replace:
			if !locked.Owner.valid() || r.PhoneRef != locked.Owner.PhoneRef || (r.Purpose == Replace && !r.Platform.Mobile()) {
				return Denied
			}
		case Phone, Email, OpenPIN, ErasePIN, Link:
			if !locked.Owner.valid() {
				return Denied
			}
		default:
			return Denied
		}
		next.Cancel()
	default:
		return Denied
	}
	if ctx.Err() != nil {
		return Unavailable
	}
	n, err := store.SaveFlow(ctx, tx, locked, next)
	if err != nil || ctx.Err() != nil {
		return Unavailable
	}
	if n != 1 {
		return Stale
	}
	if err := tx.Commit(); err != nil {
		return Unavailable
	}
	return nil
}
