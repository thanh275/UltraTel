package m3flow

import (
	"context"
	"database/sql"

	c "ultratel.local/chat/internal/chatcore"
	r "ultratel.local/chat/internal/retention"
)

func releaseCharges(ctx context.Context, tx *sql.Tx, env string, actor *c.Actor, clean r.Clean) error {
	if nilObjectDependency(ctx) || ctx.Err() != nil || tx == nil {
		return c.Unavailable
	}
	const maxSafe = 9007199254740991
	t := clean.Marker
	if env == "" || t.Room == "" || t.Revision == 0 || t.Revision > maxSafe || t.Through > maxSafe || len(clean.Invalidate) == 0 {
		return c.Invalid
	}
	switch t.Reason {
	case "manual", "clear":
		if actor == nil || actor.Ticket.Session == "" || actor.Ticket.Epoch == 0 || actor.Authorize() != nil {
			return c.Denied
		}
		switch t.Scope {
		case "self":
			if t.Viewer != actor.Key() {
				return c.Denied
			}
		case "all":
			if t.Viewer != (c.Key{}) {
				return c.Denied
			}
		default:
			return c.Invalid
		}
	case "expired":
		if actor != nil || t.Scope != "all" || t.Viewer != (c.Key{}) {
			return c.Denied
		}
	default:
		return c.Invalid
	}
	return releaseAuthorizedCharges(ctx, tx, env, clean)
}

// Only the authenticated C4 path above or a verified, terminal A4 group
// departure may reach this physical cleanup. Both keep every lock in tx.
func releaseAuthorizedCharges(ctx context.Context, tx *sql.Tx, env string, clean r.Clean) error {
	const maxSafe = 9007199254740991
	t := clean.Marker
	clear := t.Reason == "clear"
	if clear {
		if t.ID != "" || clean.Reference != "" {
			return c.Invalid
		}
	} else if t.ID == "" || t.Through == 0 || t.DropRow {
		return c.Invalid
	}
	var current string
	err := tx.QueryRowContext(ctx, `SELECT environment FROM d1.control WHERE singleton AND environment=$1`, env).Scan(&current)
	if ctx.Err() != nil {
		return c.Unavailable
	}
	if err == sql.ErrNoRows {
		return c.Stale
	}
	if err != nil {
		return c.Unavailable
	}
	if current != env {
		return c.Stale
	}
	if clear && t.Through == 0 || !clear && clean.Reference == "" {
		return nil
	}
	if err := retireReads(ctx, tx, clean); err != nil {
		return err
	}

	const match = `q.environment=$1 AND q.room_id=$2
		AND (($4::boolean AND q.message_seq <= $3)
			OR (NOT $4::boolean AND q.message_seq=$3 AND q.message_id=$5 AND q.ref_id=$6))
		AND (NOT $7::boolean OR (q.owner_id=$8 AND q.generation=$9))`
	args := []any{env, t.Room, t.Through, clear, t.ID, clean.Reference, t.Scope == "self", t.Viewer.ID, t.Viewer.Generation}
	rows, err := tx.QueryContext(ctx, `SELECT b.owner_id, b.generation, b.revision
		FROM m2.quota_books AS b
		WHERE b.environment=$1 AND EXISTS (
			SELECT 1 FROM m2.quota_charges AS q
			WHERE q.owner_id=b.owner_id AND q.generation=b.generation AND `+match+`)
		ORDER BY b.owner_id, b.generation FOR UPDATE OF b`, args...)
	if err != nil {
		return c.Unavailable
	}
	type book struct {
		owner                string
		generation, revision int64
	}
	var books []book
	for rows.Next() {
		var b book
		if rows.Scan(&b.owner, &b.generation, &b.revision) != nil {
			rows.Close()
			return c.Unavailable
		}
		if b.owner == "" || b.generation <= 0 || b.revision <= 0 || b.revision >= maxSafe {
			if rows.Close() != nil || rows.Err() != nil || ctx.Err() != nil {
				return c.Unavailable
			}
			return c.Stale
		}
		if t.Scope == "self" && (b.owner != t.Viewer.ID || uint64(b.generation) != t.Viewer.Generation) {
			if rows.Close() != nil || rows.Err() != nil || ctx.Err() != nil {
				return c.Unavailable
			}
			return c.Denied
		}
		books = append(books, b)
	}
	if rows.Close() != nil || rows.Err() != nil || ctx.Err() != nil {
		return c.Unavailable
	}
	for _, b := range books {
		if ctx.Err() != nil {
			return c.Unavailable
		}
		result, err := tx.ExecContext(ctx, `DELETE FROM m2.quota_charges AS q WHERE `+match+`
			AND q.owner_id=$10 AND q.generation=$11`, append(args, b.owner, b.generation)...)
		if err != nil {
			return c.Unavailable
		}
		n, err := result.RowsAffected()
		if err != nil || ctx.Err() != nil {
			return c.Unavailable
		}
		if n <= 0 || !clear && n != 1 {
			return c.Stale
		}
		result, err = tx.ExecContext(ctx, `UPDATE m2.quota_books SET revision=revision+1
			WHERE environment=$1 AND owner_id=$2 AND generation=$3 AND revision=$4
			AND revision>0 AND revision<9007199254740991`, env, b.owner, b.generation, b.revision)
		if err != nil {
			return c.Unavailable
		}
		n, err = result.RowsAffected()
		if err != nil || ctx.Err() != nil {
			return c.Unavailable
		}
		if n != 1 {
			return c.Stale
		}
	}
	return nil
}
