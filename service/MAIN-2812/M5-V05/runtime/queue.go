package m5runtime

import (
	"context"
	"time"
	"ultratel.local/chat/internal/admin"
)

// Local trusted scheduler only. Candidate selection is not an acknowledgement.
// Cursor advances over a selection even if some receivers are offline. Once the
// tail is reached, start another pass. Existing Deliver owns lock + final audit.
type Cursor struct {
	at            time.Time
	id, recipient string
	generation    int64
}
type Batch struct {
	Selected, Settled, Pending int
	Next                       Cursor
}

func Dispatch(ctx context.Context, s admin.Service, worker admin.Worker, after Cursor, limit int) (Batch, error) {
	var b Batch
	if worker == nil || s.Trust == nil || limit < 1 || limit > 64 || CheckDB(ctx, s, true) != nil {
		return b, unavailable
	}
	rows, e := s.DB.QueryContext(ctx, `SELECT created,id,recipient,generation FROM d1.outbox WHERE status='queued'
 AND EXISTS(SELECT FROM d1.control WHERE singleton AND environment=$1)
 AND ($2::boolean OR (created,id,recipient,generation)>($3::timestamptz,$4::text,$5::text,$6::bigint))
 ORDER BY created,id,recipient,generation LIMIT $7`, s.Environment, after.at.IsZero(), after.at, after.id, after.recipient, after.generation, limit)
	if e != nil {
		return b, unavailable
	}
	defer rows.Close()
	keys := make([]Cursor, 0, limit)
	for rows.Next() {
		var k Cursor
		if rows.Scan(&k.at, &k.id, &k.recipient, &k.generation) != nil || k.at.IsZero() || k.generation < 0 || !label.MatchString(k.id) {
			return b, unavailable
		}
		keys = append(keys, k)
	}
	if rows.Err() != nil || rows.Close() != nil {
		return b, unavailable
	}
	b.Selected = len(keys)
	b.Pending = b.Selected
	for _, k := range keys {
		if ctx.Err() != nil {
			return b, ctx.Err()
		}
		b.Next = k
		func() {
			one, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			if s.Deliver(one, k.id, k.recipient, uint64(k.generation), worker) != nil {
				return
			}
			var status string
			if s.DB.QueryRowContext(one, `SELECT status FROM d1.outbox WHERE id=$1 AND recipient=$2 AND generation=$3 AND EXISTS(SELECT FROM d1.control WHERE singleton AND environment=$4)`, k.id, k.recipient, k.generation, s.Environment).Scan(&status) != nil {
				return
			}
			switch status {
			case "delivered", "failed", "verified":
				b.Settled++
				b.Pending--
			}
		}()
	}
	if len(keys) < limit {
		b.Next = Cursor{}
	}
	if b.Pending > 0 {
		return b, unavailable
	}
	return b, nil
}

// A missing or stale data source does not yield a row. Other sources remain
// independently observable. The caller must surface the aggregate error.
func Collect(ctx context.Context, s admin.Service, location *time.Location) (int, error) {
	if CheckDB(ctx, s, true) != nil {
		return 0, unavailable
	}
	source := Metadata{DB: s.DB, Environment: s.Environment, Location: location}
	count := 0
	for _, name := range []string{"accounts", "groups", "newToday"} {
		if s.Measure(ctx, source, name) == nil {
			count++
		}
	}
	if count != 3 {
		return count, unavailable
	}
	return count, nil
}

func ScheduleBackup(ctx context.Context, s admin.Service) error {
	if CheckDB(ctx, s, true) != nil || s.Trust == nil {
		return unavailable
	}
	e := s.Due(ctx)
	if e != nil {
		return unavailable
	}
	return nil
}
