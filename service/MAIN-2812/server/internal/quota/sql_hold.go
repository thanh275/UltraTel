package quota

import (
	"time"

	c "ultratel.local/chat/internal/chatcore"
)

func (l Ledger) Reserve(a c.Actor, p Policy, h Hold, expected uint64, next Book) error {
	locked, err := l.Lock(a)
	if err != nil {
		return err
	}
	k := a.Key()
	if a.Authorize() != nil || locked.Owner != k || h.Owner != k || next.Owner != k {
		return c.Denied
	}
	if p.Revision < 1 || p.Revision > 9007199254740991 {
		return c.Invalid
	}
	if _, err := p.Limit(k); err != nil {
		return err
	}
	if expected == 0 || expected >= 9007199254740991 || locked.Version != expected || next.Version != expected+1 {
		return c.Stale
	}
	h.Until = h.Until.UTC()
	if h.ID == "" || h.Until.IsZero() || h.Until.Year() < 1 || h.Until.Year() > 9999 || !h.Until.After(a.At.UTC()) {
		return c.Invalid
	}
	if _, exists := locked.Holds[h.ID]; exists {
		return c.Stale
	}
	result, err := ReserveSpace(a, p, locked, h)
	if err != nil {
		return err
	}
	if result.Version != expected+1 || !SameBook(result, next) {
		return c.Stale
	}
	if err := validateLedgerSnapshot(result, a.At.UTC()); err != nil {
		return err
	}
	execOne := func(query string, args ...any) error {
		if a.Authorize() != nil || a.Key() != k {
			return c.Denied
		}
		if l.Ctx.Err() != nil {
			return c.Unavailable
		}
		res, err := l.Tx.ExecContext(l.Ctx, query, args...)
		if l.Ctx.Err() != nil || err != nil || res == nil {
			return c.Unavailable
		}
		n, err := res.RowsAffected()
		if l.Ctx.Err() != nil || err != nil {
			return c.Unavailable
		}
		if n != 1 {
			return c.Stale
		}
		return nil
	}
	if err := execOne(`UPDATE m2.quota_books SET revision = revision + 1
		WHERE environment = $1 AND owner_id = $2 AND generation = $3 AND revision = $4`,
		l.Environment, k.ID, int64(k.Generation), int64(expected)); err != nil {
		return err
	}
	return execOne(`INSERT INTO m2.quota_holds
		(environment, owner_id, generation, hold_id, object_id, kind, byte_count, valid_until, until_tail)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) ON CONFLICT DO NOTHING`,
		l.Environment, k.ID, int64(k.Generation), h.ID, h.Object, h.Kind, h.Bytes,
		h.Until.Truncate(time.Microsecond), int16(h.Until.Nanosecond()%1000))
}

func (l Ledger) ReadHold(a c.Actor, id string) (Hold, error) {
	if id == "" {
		return Hold{}, c.Invalid
	}
	locked, err := l.Lock(a)
	if err != nil {
		return Hold{}, err
	}
	if l.Ctx.Err() != nil {
		return Hold{}, c.Unavailable
	}
	if a.Authorize() != nil || locked.Owner != a.Key() {
		return Hold{}, c.Denied
	}
	h, ok := locked.Holds[id]
	if !ok || h.ID != id {
		return Hold{}, c.Stale
	}
	if h.Owner != a.Key() {
		return Hold{}, c.Denied
	}
	h.Until = h.Until.UTC()
	if !h.Until.After(a.At.UTC()) {
		return Hold{}, c.Stale
	}
	if l.Ctx.Err() != nil {
		return Hold{}, c.Unavailable
	}
	return h, nil
}
