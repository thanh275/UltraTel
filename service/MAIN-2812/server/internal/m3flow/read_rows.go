package m3flow

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"math"
	"strings"
	"time"

	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
	md "ultratel.local/chat/internal/media"
	"ultratel.local/chat/internal/messages"
	s "ultratel.local/chat/internal/storage"
)

const ObjectReadDDL = `CREATE TABLE IF NOT EXISTS m2.object_refs (
	room text NOT NULL CHECK (room <> ''),
	ref text NOT NULL CHECK (ref <> ''),
	message_id text NOT NULL CHECK (message_id <> ''),
	seq bigint NOT NULL CHECK (seq > 0),
	version bigint NOT NULL CHECK (version > 0),
	object_id text NOT NULL CHECK (object_id <> ''),
	expires timestamptz,
	revoked boolean NOT NULL DEFAULT false,
	PRIMARY KEY (room, ref)
);
CREATE INDEX IF NOT EXISTS object_refs_room_seq_ref ON m2.object_refs (room, seq, ref);
CREATE TABLE IF NOT EXISTS m2.object_viewer_denials (
	room text NOT NULL,
	ref text NOT NULL,
	owner_id text NOT NULL CHECK (owner_id <> ''),
	generation bigint NOT NULL CHECK (generation > 0),
	PRIMARY KEY (room, ref, owner_id, generation),
	FOREIGN KEY (room, ref) REFERENCES m2.object_refs (room, ref)
);
CREATE TABLE IF NOT EXISTS m2.object_grants (
	room text NOT NULL,
	ref text NOT NULL,
	scope_hash bytea NOT NULL CHECK (octet_length(scope_hash) = 32),
	owner_id text NOT NULL CHECK (owner_id <> ''),
	generation bigint NOT NULL CHECK (generation > 0),
	ref_version bigint NOT NULL CHECK (ref_version > 0),
	room_version bigint NOT NULL CHECK (room_version > 0),
	expires timestamptz NOT NULL,
	revoked boolean NOT NULL DEFAULT false,
	PRIMARY KEY (room, ref, scope_hash),
	FOREIGN KEY (room, ref) REFERENCES m2.object_refs (room, ref)
);`

// LockReadDomain locks the canonical room, membership, directory and immutable
// object metadata by room and object ID using only the current local transaction.
type LockReadDomain func(context.Context, *sql.Tx, c.Actor, string, string) (md.Context, error)

type ObjectReadRows struct {
	Zone string
	Lock LockReadDomain
}

func readScopeHash(t devices.Ticket) ([]byte, error) {
	if !t.Scope.Valid() || t.Epoch == 0 || t.Session == "" {
		return nil, c.Invalid
	}
	raw, err := json.Marshal(t)
	if err != nil {
		return nil, c.Unavailable
	}
	sum := sha256.Sum256(raw)
	return sum[:], nil
}

func validReadRef(room, ref string) bool {
	return room != "" && ref != "" && !strings.ContainsAny(room+ref, "\x00\uFFFD")
}

// ResolveRead uses the caller's locked actor. The caller issues or checks the
// exact lease in this transaction and revalidates the actor before commit.
func (r ObjectReadRows) ResolveRead(ctx context.Context, tx *sql.Tx, a c.Actor, room, ref string) (md.Row, md.Context, s.Grant, error) {
	fail := func(err error) (md.Row, md.Context, s.Grant, error) {
		return md.Row{}, md.Context{}, s.Grant{}, err
	}
	if ctx == nil || ctx.Err() != nil || tx == nil || r.Lock == nil || r.Zone == "" {
		return fail(c.Unavailable)
	}
	if !validReadRef(room, ref) {
		return fail(c.Invalid)
	}
	k := a.Key()
	if a.Authorize() != nil || !k.Valid() || k.Generation > 9007199254740991 {
		return fail(c.Denied)
	}
	scope, err := readScopeHash(a.Ticket)
	if err != nil {
		return fail(err)
	}
	link := s.Ref{Room: room, ID: ref}
	grant := s.Grant{Viewer: k, Room: room, Reference: ref, Device: a.Ticket.Scope.Device,
		Session: a.Ticket.Session, Epoch: a.Ticket.Epoch}
	var expires sql.NullTime
	var refVersion uint64
	err = tx.QueryRowContext(ctx, `SELECT r.message_id, r.seq, r.version, r.object_id, r.expires, r.revoked,
		g.ref_version, g.room_version, g.expires, g.revoked
		FROM m2.object_refs r JOIN m2.object_grants g ON g.room = r.room AND g.ref = r.ref
		WHERE r.room = $1 AND r.ref = $2 AND g.scope_hash = $3
		AND g.owner_id = $4 AND g.generation = $5
		AND NOT EXISTS (SELECT 1 FROM m2.object_viewer_denials d
			WHERE d.room = r.room AND d.ref = r.ref
			AND d.owner_id = g.owner_id AND d.generation = g.generation)
		FOR UPDATE OF r, g`, room, ref, scope, k.ID, k.Generation).
		Scan(&link.Message, &link.Seq, &link.Version, &link.Object, &expires, &link.Revoked,
			&refVersion, &grant.RoomVersion, &grant.Until, &grant.Revoked)
	if err == sql.ErrNoRows {
		return fail(c.Denied)
	}
	if err != nil {
		return fail(c.Unavailable)
	}
	if link.Revoked || grant.Revoked || link.Message == "" || link.Object == "" || link.Seq == 0 ||
		link.Version == 0 || refVersion != link.Version || grant.RoomVersion == 0 || !grant.Until.After(a.At) {
		return fail(c.Denied)
	}
	if expires.Valid {
		if !expires.Time.After(a.At) {
			return fail(c.Denied)
		}
		link.Expires = expires.Time
	}
	msg, err := (messages.MessageRows{Ctx: ctx, Tx: tx}).Load(room, link.Message)
	if err != nil {
		return fail(err)
	}
	if msg.Removed || msg.Expired || msg.Seq != link.Seq || msg.Media.Object != link.Object || msg.Media.Grant != ref {
		return fail(c.Denied)
	}
	state, err := r.Lock(ctx, tx, a, room, link.Object)
	if err != nil {
		return fail(c.Unavailable)
	}
	// Logical copies retain the physical object's origin, owner and version.
	if state.Room.ID != room || state.Room.Version != grant.RoomVersion || state.Zone != r.Zone ||
		state.Object.Zone != r.Zone || state.Object.ID != link.Object || state.Object.Version == "" {
		return fail(c.Denied)
	}
	row := md.Row{Message: msg, Reference: link}
	permit, err := Read(a, row, state, grant, 5*time.Minute)
	if err != nil {
		return fail(err)
	}
	if !permit.Until.UTC().Truncate(time.Microsecond).After(a.At) {
		return fail(c.Denied)
	}
	if ctx.Err() != nil {
		return fail(c.Unavailable)
	}
	return row, state, grant, nil
}

// RevokeRead requires a trusted caller to authorize the deletion scope before
// calling and roll back the transaction on any error. A nil ticket revokes the
// whole logical reference. A specific ticket leaves other grants unchanged.
func RevokeRead(ctx context.Context, tx *sql.Tx, room, ref string, expected uint64, only *devices.Ticket) error {
	if ctx == nil || ctx.Err() != nil || tx == nil {
		return c.Unavailable
	}
	if !validReadRef(room, ref) || expected == 0 || expected > math.MaxInt64 {
		return c.Invalid
	}
	var version uint64
	var revoked bool
	err := tx.QueryRowContext(ctx, `SELECT version, revoked FROM m2.object_refs
		WHERE room = $1 AND ref = $2 FOR UPDATE`, room, ref).Scan(&version, &revoked)
	if err == sql.ErrNoRows {
		return c.Stale
	}
	if err != nil {
		return c.Unavailable
	}
	if version != expected {
		return c.Stale
	}
	args := []any{room, ref}
	where := ` WHERE room = $1 AND ref = $2`
	if only != nil {
		scope, err := readScopeHash(*only)
		if err != nil {
			return err
		}
		args = append(args, scope, only.Scope.Account, only.Scope.Generation)
		where += ` AND scope_hash = $3 AND owner_id = $4 AND generation = $5`
	} else if !revoked {
		if version == math.MaxInt64 {
			return c.Stale
		}
		result, err := tx.ExecContext(ctx, `UPDATE m2.object_refs SET revoked = true, version = version + 1
			WHERE room = $1 AND ref = $2 AND version = $3`, room, ref, expected)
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
	}
	if _, err := tx.ExecContext(ctx, `UPDATE m2.object_grants SET revoked = true`+where, args...); err != nil {
		return c.Unavailable
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM m2.object_leases`+where, args...); err != nil {
		return c.Unavailable
	}
	return nil
}
