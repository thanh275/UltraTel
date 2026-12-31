package m3flow

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"math"
	"strings"
	"unicode/utf8"

	c "ultratel.local/chat/internal/chatcore"
)

// ReferenceLeaseDDL is for offline provisioning. Only the trusted issuer writes leases.
const ReferenceLeaseDDL = `CREATE TABLE m2.reference_leases (
    ref text PRIMARY KEY,
    owner_id text NOT NULL,
    generation bigint NOT NULL CHECK (generation > 0),
    room text NOT NULL,
    purpose text NOT NULL,
    ref_version bigint NOT NULL CHECK (ref_version > 0),
    scope_hash bytea NOT NULL CHECK (octet_length(scope_hash) = 32),
    until_at timestamptz NOT NULL,
    revoked boolean NOT NULL
);`

var _ LockReference = LockSQLReference

// LockSQLReference holds the matching issuer lease lock until the caller ends tx.
func LockSQLReference(ctx context.Context, tx *sql.Tx, a c.Actor, room, purpose, ref string) (ReferenceLease, error) {
	return lockIssuerLease(ctx, tx, a, room, purpose, ref, false)
}

func lockCopyEnvelope(ctx context.Context, tx *sql.Tx, a c.Actor, room, purpose, ref string) (ReferenceLease, error) {
	if purpose != "message" {
		return ReferenceLease{}, c.Denied
	}
	return lockIssuerLease(ctx, tx, a, room, purpose, ref, true)
}

func lockIssuerLease(ctx context.Context, tx *sql.Tx, a c.Actor, room, purpose, ref string, forCopy bool) (ReferenceLease, error) {
	if ctx == nil || ctx.Err() != nil || tx == nil {
		return ReferenceLease{}, c.Unavailable
	}
	s := a.Ticket.Scope
	if !validSession(a) || s.Generation == 0 || s.Generation > math.MaxInt64 ||
		!utf8.ValidString(s.Account) || !utf8.ValidString(s.Device) || !utf8.ValidString(a.Ticket.Session) ||
		!utf8.ValidString(room) || !utf8.ValidString(ref) || strings.TrimSpace(room) == "" || strings.TrimSpace(ref) == "" {
		return ReferenceLease{}, c.Denied
	}
	switch purpose {
	case "message", "quote", "draft_text", "alias":
	default:
		return ReferenceLease{}, c.Denied
	}
	issued := purpose
	if forCopy {
		if purpose != "message" {
			return ReferenceLease{}, c.Denied
		}
		issued = "copy_message"
	}
	data, err := json.Marshal(a.Ticket)
	if err != nil {
		return ReferenceLease{}, c.Denied
	}
	hash := sha256.Sum256(data)
	var lease ReferenceLease
	var version int64
	err = tx.QueryRowContext(ctx, `SELECT ref_version, until_at, revoked FROM m2.reference_leases
WHERE ref = $1 AND room = $2 AND generation = $3 AND owner_id = $4 AND purpose = $5 AND scope_hash = $6
FOR UPDATE`, ref, room, int64(s.Generation), s.Account, issued, hash[:]).Scan(&version, &lease.Until, &lease.Revoked)
	if ctx.Err() != nil {
		return ReferenceLease{}, c.Unavailable
	}
	if err != nil || lease.Revoked || version <= 0 || lease.Until.IsZero() {
		return ReferenceLease{}, c.Denied
	}
	err = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&lease.CheckedAt)
	if err != nil || ctx.Err() != nil {
		return ReferenceLease{}, c.Unavailable
	}
	if lease.CheckedAt.IsZero() || lease.CheckedAt.Before(a.At) || !lease.Until.After(lease.CheckedAt) {
		return ReferenceLease{}, c.Denied
	}
	lease.Ticket = a.Ticket
	lease.Envelope = c.Sealed{Ref: ref, Purpose: purpose, Room: room, Author: a.Key(), Version: uint64(version)}
	return lease, nil
}
