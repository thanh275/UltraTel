package admin

import (
	"context"
	"database/sql"
	"time"

	"ultratel.local/chat/internal/backup"
	"ultratel.local/chat/snapshot"
)

// The field order is also the wire order of the existing signed Mac payload.
// Never include this type in the owner-facing Page or a notification.
type BackupCompletion struct {
	Pin      backup.Pin
	Receipt  snapshot.Receipt
	Schedule Schedule
}

// PendingBackup selects the single manual or scheduled job. A read is neither
// a claim nor a receipt. The private Mac receiver must coalesce by environment
// and ID. All reads finish before any transfer; Deliver rechecks the schedule.
func (s Service) PendingBackup(ctx context.Context) (Event, Schedule, bool, error) {
	if ctx.Err() != nil || s.DB == nil || s.Trust == nil {
		return Event{}, Schedule{}, false, missing
	}
	tx, err := s.DB.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return Event{}, Schedule{}, false, missing
	}
	defer tx.Rollback()
	v, err := s.load(ctx, tx, false)
	if err != nil {
		return Event{}, Schedule{}, false, err
	}
	const q = `SELECT id,revision,created,recipient='',generation=0,target='system',payload='{}'::jsonb
 FROM d1.outbox WHERE topic='backup.run' AND status='queued' ORDER BY created,id LIMIT 2`
	rows, err := tx.QueryContext(ctx, q)
	if err != nil {
		return Event{}, Schedule{}, false, missing
	}
	defer rows.Close()
	var ev Event
	found := false
	for rows.Next() {
		var recipient, generation, target, empty bool
		if found || rows.Scan(&ev.ID, &ev.Revision, &ev.Created, &recipient, &generation, &target, &empty) != nil || !recipient || !generation || !target || !empty || !token.MatchString(ev.ID) || ev.Revision < 1 || ev.Revision > v.Revision || ev.Created.IsZero() || ev.Created.After(time.Now()) {
			return Event{}, Schedule{}, false, conflict
		}
		ev.Topic, ev.Target, ev.Environment = "backup.run", "system", s.Environment
		ev.Created = ev.Created.UTC()
		found = true
	}
	if rows.Err() != nil || rows.Close() != nil {
		return Event{}, Schedule{}, false, missing
	}
	var plan Schedule
	if found {
		plan, err = schedule(ctx, tx, v)
		if err != nil {
			return Event{}, Schedule{}, false, err
		}
		plan.Previous = plan.Previous.UTC()
	}
	if ctx.Err() != nil || tx.Commit() != nil {
		return Event{}, Schedule{}, false, missing
	}
	return ev, plan, found, nil
}
