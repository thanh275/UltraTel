package quota

import (
	"slices"
	"strings"
	"time"

	c "ultratel.local/chat/internal/chatcore"
)

func sameLedgerHold(x, y Hold) bool {
	return x.Owner == y.Owner && x.ID == y.ID && x.Object == y.Object &&
		x.Kind == y.Kind && x.Bytes == y.Bytes && x.Until.UTC().Equal(y.Until.UTC())
}

func SameBook(x, y Book) bool {
	if x.Owner != y.Owner || x.Version != y.Version || len(x.Charges) != len(y.Charges) || len(x.Holds) != len(y.Holds) {
		return false
	}
	refs := make(map[string]Charge, len(x.Charges))
	for _, row := range x.Charges {
		if _, exists := refs[row.Ref]; exists || row.Ref == "" || row.Owner != x.Owner {
			return false
		}
		refs[row.Ref] = row
	}
	for _, row := range y.Charges {
		prev, ok := refs[row.Ref]
		if !ok || prev.Owner != row.Owner || prev.Object != row.Object || prev.Kind != row.Kind ||
			prev.Bytes != row.Bytes || prev.Saved != row.Saved || !prev.Sent.UTC().Equal(row.Sent.UTC()) {
			return false
		}
		delete(refs, row.Ref)
	}
	for id, h := range x.Holds {
		other, ok := y.Holds[id]
		if !ok || id == "" || h.ID != id || h.Owner != x.Owner || !sameLedgerHold(h, other) {
			return false
		}
	}
	return true
}

// Publish requires the caller to apply owner hides, message, grants, audit and
// outbox in this transaction and roll back the entire transaction on any error.
func (l Ledger) Publish(a c.Actor, p Policy, h Hold, x Charge, next Book, drop []string, room, message string, seq uint64) error {
	const maxRevision = 9007199254740991
	b, err := l.Lock(a)
	if err != nil {
		return err
	}
	k := a.Key()
	if b.Owner != k || h.Owner != k || x.Owner != k || next.Owner != k {
		return c.Denied
	}
	if strings.TrimSpace(room) == "" || strings.TrimSpace(message) == "" || seq == 0 || seq > maxRevision {
		return c.Invalid
	}
	if _, err := p.Limit(k); err != nil || p.Revision < 1 || p.Revision > maxRevision {
		return c.Invalid
	}
	if b.Version < 1 || b.Version >= maxRevision || next.Version != b.Version+1 {
		return c.Stale
	}
	x.Sent = x.Sent.UTC()
	if x.Sent.IsZero() || x.Sent.Year() < 1 || x.Sent.Year() > 9999 || !x.Sent.Equal(a.At.UTC()) {
		return c.Invalid
	}
	canonical, ok := b.Holds[h.ID]
	if !ok || !sameLedgerHold(canonical, h) || !canonical.Until.After(a.At.UTC()) {
		return c.Stale
	}
	want, remove, err := Settle(a, p, b, canonical, x)
	if err != nil {
		switch err {
		case c.Denied, c.Invalid, c.Stale, c.Unavailable:
			return err
		default:
			return c.Stale
		}
	}
	if want.Version != b.Version+1 || !SameBook(want, next) || !slices.Equal(remove, drop) {
		return c.Stale
	}
	if a.Authorize() != nil {
		return c.Denied
	}
	exec := func(query string, args ...any) error {
		params := append([]any{l.Environment, k.ID, int64(k.Generation)}, args...)
		if l.Ctx.Err() != nil {
			return c.Unavailable
		}
		result, err := l.Tx.ExecContext(l.Ctx, query, params...)
		if l.Ctx.Err() != nil || err != nil || result == nil {
			return c.Unavailable
		}
		n, err := result.RowsAffected()
		if l.Ctx.Err() != nil || err != nil {
			return c.Unavailable
		}
		if n != 1 {
			return c.Stale
		}
		return nil
	}
	if err := exec(`UPDATE m2.quota_books SET revision = $4
		WHERE environment = $1 AND owner_id = $2 AND generation = $3 AND revision = $5`,
		int64(want.Version), int64(b.Version)); err != nil {
		return err
	}
	until := canonical.Until.UTC()
	if err := exec(`DELETE FROM m2.quota_holds
		WHERE environment = $1 AND owner_id = $2 AND generation = $3 AND hold_id = $4
		AND object_id = $5 AND kind = $6 AND byte_count = $7 AND valid_until = $8 AND until_tail = $9`,
		canonical.ID, canonical.Object, canonical.Kind, canonical.Bytes,
		until.Truncate(time.Microsecond), int64(until.Nanosecond()%1000)); err != nil {
		return err
	}
	for _, ref := range remove {
		if l.Ctx.Err() != nil {
			return c.Unavailable
		}
		var roomID, objectID string
		err := l.Tx.QueryRowContext(l.Ctx, `SELECT q.room_id, q.object_id
			FROM m2.quota_charges AS q
			JOIN m2.object_refs AS r ON r.room = q.room_id AND r.ref = q.ref_id
			AND r.message_id = q.message_id AND r.seq = q.message_seq AND r.object_id = q.object_id
			WHERE q.environment = $1 AND q.owner_id = $2 AND q.generation = $3 AND q.ref_id = $4
			AND q.saved = false AND q.kind IN ('image', 'video', 'voice', 'file')
			FOR UPDATE OF r, q`, l.Environment, k.ID, int64(k.Generation), ref).Scan(&roomID, &objectID)
		if l.Ctx.Err() != nil || err != nil {
			return c.Unavailable
		}
		if strings.TrimSpace(roomID) == "" || strings.TrimSpace(objectID) == "" || strings.TrimSpace(ref) == "" {
			return c.Stale
		}
		matched := false
		for _, charge := range b.Charges {
			if charge.Ref == ref {
				if matched || charge.Owner != k || charge.Object != objectID || charge.Saved || !allowed(charge.Kind) {
					return c.Stale
				}
				matched = true
			}
		}
		if !matched {
			return c.Stale
		}
		if l.Ctx.Err() != nil {
			return c.Unavailable
		}
		result, err := l.Tx.ExecContext(l.Ctx, `INSERT INTO m2.object_viewer_denials (room, ref, owner_id, generation)
			VALUES ($1, $2, $3, $4)`, roomID, ref, k.ID, int64(k.Generation))
		if l.Ctx.Err() != nil || err != nil || result == nil {
			return c.Unavailable
		}
		n, err := result.RowsAffected()
		if l.Ctx.Err() != nil || err != nil {
			return c.Unavailable
		}
		if n != 1 {
			return c.Stale
		}
		result, err = l.Tx.ExecContext(l.Ctx, `UPDATE m2.object_grants SET revoked = true
			WHERE room = $1 AND ref = $2 AND owner_id = $3 AND generation = $4`,
			roomID, ref, k.ID, int64(k.Generation))
		if l.Ctx.Err() != nil || err != nil || result == nil {
			return c.Unavailable
		}
		result, err = l.Tx.ExecContext(l.Ctx, `DELETE FROM m2.object_leases
			WHERE room = $1 AND ref = $2 AND owner_id = $3 AND generation = $4`,
			roomID, ref, k.ID, int64(k.Generation))
		if l.Ctx.Err() != nil || err != nil || result == nil {
			return c.Unavailable
		}
		if err := exec(`DELETE FROM m2.quota_charges
			WHERE environment = $1 AND owner_id = $2 AND generation = $3 AND ref_id = $4
			AND saved = FALSE AND kind IN ('image', 'video', 'voice', 'file')`, ref); err != nil {
			return err
		}
	}
	return exec(`INSERT INTO m2.quota_charges
		(environment, owner_id, generation, ref_id, object_id, kind, byte_count, sent_at, sent_tail, saved, room_id, message_id, message_seq)
		SELECT $1, $2, $3, r.ref, r.object_id, $6, $7, $8, $9, $10, r.room, r.message_id, r.seq
		FROM m2.object_refs AS r
		WHERE r.room = $11 AND r.ref = $4 AND r.message_id = $12 AND r.seq = $13
		AND r.object_id = $5 AND r.version = 1 AND NOT r.revoked`,
		x.Ref, x.Object, x.Kind, x.Bytes, x.Sent.Truncate(time.Microsecond), int64(x.Sent.Nanosecond()%1000), x.Saved,
		room, message, int64(seq))
}
