package messages

import (
	"database/sql"
	"errors"
	"math"
	"reflect"

	c "ultratel.local/chat/internal/chatcore"
)

func historyContext(ctx any) bool {
	v := reflect.ValueOf(ctx)
	if !v.IsValid() {
		return false
	}
	switch v.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return !v.IsNil()
	}
	return true
}

func historyMessage(room, id string, seq, revision int64, body []byte) (Message, error) {
	if id == "" || seq <= 0 || revision <= 0 {
		return Message{}, c.Invalid
	}
	m, err := decodeRow(body)
	if err != nil || m.ID != id || m.Room != room || m.Seq != uint64(seq) || m.Version != uint64(revision) {
		return Message{}, c.Invalid
	}
	return m, nil
}

// LockPage accepts only a trusted cursor offset after the caller locks the actor,
// room and directory. A zero offset starts at the newest message. A spare
// eligible item lets sync.Page compute a continuation even across expired rows.
func (r MessageRows) LockPage(a c.Actor, room c.Room, before uint64, limit int) ([]Message, error) {
	if !historyContext(r.Ctx) || r.Tx == nil || r.Ctx.Err() != nil {
		return nil, c.Unavailable
	}
	if limit < 1 || limit > 100 || before > math.MaxInt64+1 {
		return nil, c.Invalid
	}
	seat, ok := room.Seat(a.Key())
	if !ok || room.Check(a) != nil {
		return nil, c.Denied
	}
	low := max(seat.ClearedThrough, seat.Cutover)
	if seat.HistoryFloor > 0 {
		low = max(low, seat.HistoryFloor-1)
	}
	result := make([]Message, 0, limit+1)
	if low >= math.MaxInt64 || before > 0 && before <= low+1 {
		return result, nil
	}
	high := int64(math.MaxInt64)
	if before > 0 {
		high = int64(before - 1)
	}
	const batch = 128
	const q = `SELECT id,seq,revision,encoded FROM m2.message_rows
 WHERE room=$1 AND seq>$2 AND seq<=$3 ORDER BY seq DESC LIMIT $4 FOR SHARE`
	ids := make(map[string]bool, limit+1)
	seqs := make(map[uint64]bool, limit+1)
	for high > int64(low) && len(result) <= limit {
		rows, err := r.Tx.QueryContext(r.Ctx, q, room.ID, int64(low), high, batch)
		if err != nil {
			return nil, c.Unavailable
		}
		count := 0
		for len(result) <= limit && rows.Next() {
			var id string
			var seq, revision int64
			var body []byte
			if err := rows.Scan(&id, &seq, &revision, &body); err != nil {
				rows.Close()
				return nil, c.Unavailable
			}
			msg, err := historyMessage(room.ID, id, seq, revision, body)
			if err != nil || seq > high || seq <= int64(low) || ids[id] || seqs[msg.Seq] {
				rows.Close()
				return nil, c.Invalid
			}
			high = seq - 1
			count++
			// Access, not Live, preserves deleted and individually hidden tombstones.
			ids[id] = true
			seqs[msg.Seq] = true
			if msg.Access(a, room) {
				result = append(result, msg)
			}
		}
		if rows.Close() != nil || rows.Err() != nil || r.Ctx.Err() != nil {
			return nil, c.Unavailable
		}
		if count < batch {
			break
		}
	}
	if len(result) == 0 {
		return result, nil
	}

	// Missing quote sources can have been purged. Never treat a failed read as
	// absence. Supplemental rows must be older than the entire candidate page;
	// otherwise they could reorder it or bypass a cursor or history boundary.
	const source = `SELECT seq,revision,encoded FROM m2.message_rows
 WHERE room=$1 AND id=$2 FOR SHARE`
	candidates := len(result)
	last := result[candidates-1].Seq
	for _, m := range result[:candidates] {
		id := m.Quote.Source
		if id == "" || ids[id] || !m.Live(a, room) {
			continue
		}
		var seq, revision int64
		var body []byte
		err := r.Tx.QueryRowContext(r.Ctx, source, room.ID, id).Scan(&seq, &revision, &body)
		if r.Ctx.Err() != nil {
			return nil, c.Unavailable
		}
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return nil, c.Unavailable
		}
		msg, err := historyMessage(room.ID, id, seq, revision, body)
		if err != nil || seqs[msg.Seq] {
			return nil, c.Invalid
		}
		ids[id] = true
		seqs[msg.Seq] = true
		if msg.Seq >= last || !msg.Live(a, room) {
			continue
		}
		if candidates <= limit {
			return nil, c.Stale
		}
		result = append(result, msg)
	}
	if r.Ctx.Err() != nil {
		return nil, c.Unavailable
	}
	return result, nil
}
