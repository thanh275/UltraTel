package devices

import (
	"context"
	"database/sql"
	"time"
	"ultratel.local/chat/internal/access"
	"ultratel.local/chat/internal/identity"
)

// LockedRefresh is a trusted server snapshot, never a wire payload.
type LockedRefresh struct {
	Registry Registry
	Current  Ticket
	Revision uint64
	At       time.Time
}

// RefreshRows must use only the supplied transaction and context under locks
// for all proof and authority checks, unique operation claims, deduplication,
// reservations, writes, event/outbox records and conditional updates. No network,
// event delivery, independent transactions or retries are permitted.
// LockRefresh must claim the single-use operation, verify fresh authenticated
// transport proof bound to the exact current ticket, revision and operation,
// and load the locked canonical records and server time. A public ticket alone
// is never proof.
// SaveRefresh must conditionally consume the operation exactly once against
// the locked ticket and revision. Only on rotation must it persist the locked
// replacement, bind fresh proof and retire the old handle and all associated
// content capabilities. It must preserve bans and attempts and leave blocked
// records unchanged. It returns the affected row count of the final CAS.
type RefreshRows interface {
	LockRefresh(ctx context.Context, tx *sql.Tx, operationID string) (LockedRefresh, error)
	SaveRefresh(ctx context.Context, tx *sql.Tx, operationID string, old Ticket, next Registry, fresh Ticket, status access.Status) (int64, error)
}

// CommitLockedRefresh rotates a PIN-gate handle only. Open grants no content
// access. A failed or ambiguous commit must never be retried here.
func CommitLockedRefresh(ctx context.Context, db *sql.DB, store RefreshRows, operationID string) (Ticket, access.Status, error) {
	unavailable := func() (Ticket, access.Status, error) {
		return Ticket{}, access.Unavailable, identity.Unavailable
	}
	if ctx == nil || db == nil || store == nil || operationID == "" || ctx.Err() != nil {
		return unavailable()
	}
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return unavailable()
	}
	defer tx.Rollback()

	locked, err := store.LockRefresh(ctx, tx, operationID)
	if err != nil || ctx.Err() != nil {
		return unavailable()
	}
	old := locked.Current
	if !locked.Registry.Current(old) || old.Session == "" || locked.At.IsZero() || locked.Revision == 0 {
		return unavailable()
	}
	device := locked.Registry.Machines[old.Scope.Device]
	if device.Revision != locked.Revision {
		return unavailable()
	}
	next := locked.Registry.Copy()
	fresh, status, err := next.RefreshLocked(old.Scope, old.Session, locked.Revision, locked.At)
	if err != nil {
		return unavailable()
	}
	switch status {
	case access.Open:
		if old.Epoch == ^uint64(0) || fresh.Epoch != old.Epoch+1 || fresh.Scope != old.Scope || fresh.Session != old.Session || !next.Current(fresh) || next.Authorize(fresh, locked.At) {
			return unavailable()
		}
		device.Epoch++
		device.Unlocked = false
	case access.Timed, access.RemoteLocked:
		if fresh != (Ticket{}) {
			return unavailable()
		}
	default:
		return unavailable()
	}
	if next.Machines[old.Scope.Device] != device || ctx.Err() != nil {
		return unavailable()
	}
	affected, err := store.SaveRefresh(ctx, tx, operationID, old, next, fresh, status)
	if err != nil || affected != 1 || ctx.Err() != nil {
		return unavailable()
	}
	if err := tx.Commit(); err != nil {
		return unavailable()
	}
	return fresh, status, nil
}
