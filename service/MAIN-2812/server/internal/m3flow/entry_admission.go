package m3flow

import (
	"context"
	"database/sql"
	"sync/atomic"

	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/identity"
)

// AttachRegistration preserves the original EnrollmentWriter injection.
// It never supplies a second writer or introduces a competing entry_claim.
// Read checks the bound A1 receipt under the existing live admission lease.
func AttachRegistration(l *EntryLease, db *sql.DB, platform identity.Platform, flow string,
	read func(context.Context, *sql.Tx) (identity.Step, c.Key, error)) error {
	if l == nil || db == nil || read == nil || l.Operation != "register" || l.Key == "" || !platform.Mobile() ||
		!sessionEnvironment.MatchString(flow) || l.Current == nil || l.Release == nil || !l.Current() ||
		l.SQL != nil || l.Commands != nil || l.Restart != nil || l.Read != nil || l.DispatchOTP != nil {
		return c.Denied
	}
	l.Commands = &EntryCommands{Operation: l.Operation, Key: l.Key, Platform: string(platform)}
	current := l.Current
	lease := *l
	var used atomic.Bool
	l.Read = func(ctx context.Context) (map[string]any, error) {
		if !used.CompareAndSwap(false, true) || missingEntryProvider(ctx) || ctx.Err() != nil || !current() {
			return nil, c.Denied
		}
		call, stop, err := lease.Bound(ctx, nil)
		if err != nil {
			return nil, err
		}
		defer stop()
		ctx = call
		tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
		if err != nil {
			return nil, c.Unavailable
		}
		defer tx.Rollback()
		// BeginTx can wait for a pooled connection beyond the lease lifetime.
		if ctx.Err() != nil || !current() || ctx.Err() != nil {
			return nil, c.Denied
		}
		step, key, err := read(ctx, tx)
		if err != nil || ctx.Err() != nil || !current() || ctx.Err() != nil {
			return nil, c.Denied
		}
		var out map[string]any
		switch step {
		case identity.Pending:
			if key != (c.Key{}) {
				return nil, c.Denied
			}
			out = map[string]any{"state": "pending"}
		case identity.Done:
			if !sessionEnvironment.MatchString(key.ID) || key.Generation != 1 {
				return nil, c.Denied
			}
			out = map[string]any{"state": "committed", "account_id": key.ID, "generation": int64(key.Generation)}
		default:
			return nil, c.Denied
		}
		if !current() || ctx.Err() != nil || tx.Commit() != nil || ctx.Err() != nil || !current() || ctx.Err() != nil {
			return nil, c.Unavailable
		}
		return out, nil
	}
	return nil
}
