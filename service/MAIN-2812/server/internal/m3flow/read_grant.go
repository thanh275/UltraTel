package m3flow

import (
	"context"
	"database/sql"
	"math"
	"time"

	c "ultratel.local/chat/internal/chatcore"
)

// GrantRead requires trusted authority after A3 verification. The caller must
// roll back the transaction on any error and revalidate the actor before commit.
func (r ObjectReadRows) GrantRead(ctx context.Context, tx *sql.Tx, a c.Actor, room, ref string, version, roomVersion uint64, until time.Time) error {
	if ctx == nil || ctx.Err() != nil || tx == nil || r.Lock == nil || r.Zone == "" {
		return c.Unavailable
	}
	if !validReadRef(room, ref) || version == 0 || version > math.MaxInt64 || roomVersion == 0 || roomVersion > math.MaxInt64 {
		return c.Invalid
	}
	k := a.Key()
	if a.Authorize() != nil || !k.Valid() || k.Generation > 9007199254740991 {
		return c.Denied
	}
	if !until.After(a.At) || until.After(a.At.Add(5*time.Minute)) {
		return c.Invalid
	}
	until = until.UTC().Truncate(time.Microsecond)
	if !until.After(a.At) {
		return c.Invalid
	}
	scope, err := readScopeHash(a.Ticket)
	if err != nil {
		return err
	}
	var current uint64
	var revoked bool
	var expires sql.NullTime
	err = tx.QueryRowContext(ctx, `SELECT version, revoked, expires FROM m2.object_refs r
		WHERE r.room = $1 AND r.ref = $2
		AND NOT EXISTS (SELECT 1 FROM m2.object_viewer_denials d
			WHERE d.room = r.room AND d.ref = r.ref
			AND d.owner_id = $3 AND d.generation = $4)
		FOR UPDATE`, room, ref, k.ID, k.Generation).Scan(&current, &revoked, &expires)
	if err == sql.ErrNoRows {
		return c.Stale
	}
	if err != nil {
		return c.Unavailable
	}
	if current != version {
		return c.Stale
	}
	if revoked || (expires.Valid && (!expires.Time.After(a.At) || until.After(expires.Time))) {
		return c.Denied
	}
	result, err := tx.ExecContext(ctx, `INSERT INTO m2.object_grants AS g
		(room, ref, scope_hash, owner_id, generation, ref_version, room_version, expires)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		ON CONFLICT (room, ref, scope_hash) DO UPDATE SET expires = EXCLUDED.expires
		WHERE NOT g.revoked AND g.ref_version = EXCLUDED.ref_version
		AND g.room_version = EXCLUDED.room_version
		AND g.owner_id = EXCLUDED.owner_id AND g.generation = EXCLUDED.generation`,
		room, ref, scope, k.ID, k.Generation, version, roomVersion, until)
	if err != nil {
		return c.Unavailable
	}
	n, err := result.RowsAffected()
	if err != nil {
		return c.Unavailable
	}
	if n != 1 {
		return c.Stale
	}
	row, _, grant, err := r.ResolveRead(ctx, tx, a, room, ref)
	if err != nil {
		return err
	}
	var refExpiry time.Time
	if expires.Valid {
		refExpiry = expires.Time.UTC().Truncate(time.Microsecond)
	}
	if row.Reference.Version != version || grant.RoomVersion != roomVersion ||
		!row.Reference.Expires.UTC().Truncate(time.Microsecond).Equal(refExpiry) ||
		!grant.Until.UTC().Truncate(time.Microsecond).Equal(until) {
		return c.Stale
	}
	return nil
}
