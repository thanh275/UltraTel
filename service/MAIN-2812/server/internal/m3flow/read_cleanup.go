package m3flow

import (
	"context"
	"database/sql"

	c "ultratel.local/chat/internal/chatcore"
	r "ultratel.local/chat/internal/retention"
)

// retireReads uses the authorized cleanup plan and transaction from releaseCharges.
func retireReads(ctx context.Context, tx *sql.Tx, clean r.Clean) error {
	if nilObjectDependency(ctx) || ctx.Err() != nil || tx == nil {
		return c.Unavailable
	}
	const maxSafe = 9007199254740991
	const window = 128
	t := clean.Marker
	invalidate := false
	for _, name := range clean.Invalidate {
		if name == "object_grant" {
			invalidate = true
			break
		}
	}
	if !invalidate || t.Room == "" || t.Through == 0 || t.Through > maxSafe {
		return c.Invalid
	}
	switch t.Scope {
	case "self":
		if !t.Viewer.Valid() {
			return c.Denied
		}
	case "all":
		if t.Viewer != (c.Key{}) {
			return c.Denied
		}
	default:
		return c.Invalid
	}
	clear := t.Reason == "clear"
	switch t.Reason {
	case "clear":
		if t.ID != "" || clean.Reference != "" {
			return c.Invalid
		}
	case "manual", "expired":
		if t.ID == "" || clean.Reference == "" || t.DropRow {
			return c.Invalid
		}
		if t.Reason == "expired" && t.Scope != "all" {
			return c.Denied
		}
	default:
		return c.Invalid
	}

	type reference struct {
		ref     string
		version int64
	}
	after := ""
	for {
		if ctx.Err() != nil {
			return c.Unavailable
		}
		rows, err := tx.QueryContext(ctx, `SELECT ref, message_id, seq, version
			FROM m2.object_refs
			WHERE room=$1 AND (($2::boolean AND seq <= $3)
				OR (NOT $2::boolean AND seq=$3 AND message_id=$4 AND ref=$5))
			AND ($6::text='' OR ref COLLATE "C" > $6)
			ORDER BY ref COLLATE "C" LIMIT 128 FOR UPDATE`,
			t.Room, clear, t.Through, t.ID, clean.Reference, after)
		if err != nil {
			return c.Unavailable
		}
		batch := make([]reference, 0, window)
		last := after
		for rows.Next() {
			var item reference
			var id string
			var seq int64
			if rows.Scan(&item.ref, &id, &seq, &item.version) != nil {
				rows.Close()
				return c.Unavailable
			}
			if item.ref <= last || id == "" || seq <= 0 || uint64(seq) > t.Through ||
				item.version <= 0 || item.version > maxSafe || len(batch) >= window ||
				!clear && (item.ref != clean.Reference || id != t.ID || uint64(seq) != t.Through) {
				if rows.Close() != nil || rows.Err() != nil || ctx.Err() != nil {
					return c.Unavailable
				}
				return c.Stale
			}
			batch = append(batch, item)
			last = item.ref
		}
		if rows.Close() != nil || rows.Err() != nil || ctx.Err() != nil {
			return c.Unavailable
		}
		if !clear && len(batch) != 1 {
			return c.Stale
		}
		for _, item := range batch {
			if ctx.Err() != nil {
				return c.Unavailable
			}
			if t.Scope == "all" {
				if err := RevokeRead(ctx, tx, t.Room, item.ref, uint64(item.version), nil); err != nil {
					return err
				}
				continue
			}
			for _, statement := range [...]string{
				`UPDATE m2.object_grants SET revoked=true
				 WHERE room=$1 AND ref=$2 AND owner_id=$3 AND generation=$4`,
				`DELETE FROM m2.object_leases
				 WHERE room=$1 AND ref=$2 AND owner_id=$3 AND generation=$4`,
			} {
				result, err := tx.ExecContext(ctx, statement, t.Room, item.ref, t.Viewer.ID, t.Viewer.Generation)
				if err != nil {
					return c.Unavailable
				}
				n, err := result.RowsAffected()
				if err != nil || ctx.Err() != nil {
					return c.Unavailable
				}
				if n < 0 {
					return c.Stale
				}
			}
		}
		if ctx.Err() != nil {
			return c.Unavailable
		}
		if !clear || len(batch) < window {
			return nil
		}
		after = last
	}
}
