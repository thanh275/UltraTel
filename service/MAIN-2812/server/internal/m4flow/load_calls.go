package m4flow

import (
	"context"
	"database/sql"
	"maps"
	"reflect"
	"time"

	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/rtc"
)

// NewSQLCalls requires the host to invalidate old media grants and fence tracks
// before recovery. Membership leases survive independently of media grants.
func NewSQLCalls(db *sql.DB, host CallRows, feed TransportFeed, adapter rtc.MediaAdapter, resolver rtc.TransportResolver) (*Ledger, func(), error) {
	for _, dependency := range []any{db, host, feed, adapter, resolver} {
		v := reflect.ValueOf(dependency)
		switch v.Kind() {
		case reflect.Invalid:
			return nil, nil, c.Unavailable
		case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
			if v.IsNil() {
				return nil, nil, c.Unavailable
			}
		}
	}
	parent := context.Background()
	if r, ok := host.(*NativeRows); ok {
		if r.db != db || !r.alive(r.life) || r.loaded.Load() || r.ledger.Load() != nil {
			return nil, nil, c.Unavailable
		}
		parent = r.life
	}
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return nil, nil, c.Unavailable
	}
	defer tx.Rollback()
	mark, err := lockWriter(ctx, tx)
	if err != nil {
		return nil, nil, callSQLError(err)
	}
	active, history, err := host.Load(ctx, tx)
	if err != nil {
		return nil, nil, callSQLError(err)
	}
	d := newDelta(mark.sequence)
	for id, x := range active {
		if id != x.ID || !validCallText(id) || !validCallText(x.Room) || !x.Live() || !x.Host.Valid() || (x.Mode != "audio" && x.Mode != "video") {
			return nil, nil, c.Invalid
		}
		for key, leg := range x.Legs {
			if !key.Valid() || leg.Lease.IsZero() || leg.Mic || leg.Camera || leg.Connected {
				return nil, nil, c.Invalid
			}
		}
		d.Calls[id] = x.Copy()
	}
	sequences := make(map[uint64]bool, len(history))
	for id, entry := range history {
		if id == "" || entry.ID != id || entry.Seq == 0 || entry.Seq > mark.sequence || sequences[entry.Seq] {
			return nil, nil, c.Invalid
		}
		if _, ok := d.Calls[id]; ok {
			return nil, nil, c.Invalid
		}
		sequences[entry.Seq] = true
		entry.Audience = maps.Clone(entry.Audience)
		entry.Joined = maps.Clone(entry.Joined)
		entry.Declined = maps.Clone(entry.Declined)
		entry.Hidden = maps.Clone(entry.Hidden)
		d.Entries[id] = entry
	}
	source := &sqlCalls{db: db, rows: host, mark: mark}
	l, stop, err := NewProtectedLedger(source, feed, adapter, resolver)
	if err != nil {
		return nil, nil, callSQLError(err)
	}
	l.mu.Lock()
	err = l.check(d)
	if r, ok := host.(*NativeRows); ok && !r.alive(ctx) {
		err = c.Unavailable
	}
	if err == nil {
		if tx.Commit() != nil {
			err = c.Unavailable
		} else {
			l.active, l.entries, l.seq = d.Calls, d.Entries, mark.sequence
		}
	}
	l.mu.Unlock()
	if err != nil {
		stop()
		return nil, nil, callSQLError(err)
	}
	if rows, ok := host.(*NativeRows); ok {
		// Publish the private entry point only after recovery has committed.
		life, detach := context.WithCancel(rows.life)
		l.attachment = life
		if !rows.alive(ctx) || life.Err() != nil || !rows.ledger.CompareAndSwap(nil, l) {
			detach()
			stop()
			return nil, nil, c.Unavailable
		}
		previous := stop
		stop = func() {
			if rows.ledger.CompareAndSwap(l, nil) {
				// Break outstanding requests even when unsubscribe or a transport
				// callback blocks. Only the owner of the exact publication may detach.
				detach()
				previous()
			}
		}
	}
	return l, stop, nil
}
