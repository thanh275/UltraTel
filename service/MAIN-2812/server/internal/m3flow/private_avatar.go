package m3flow

import (
	"bytes"
	"context"
	"database/sql"
	"sync/atomic"
	"time"

	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
	p "ultratel.local/chat/internal/profile"
)

type MediaRequest struct {
	Ticket             devices.Ticket
	Purpose, Reference string
	Revision           uint64
}
type MediaAttestation struct {
	Request       MediaRequest
	Proof         [32]byte
	Issued, Until time.Time
}

func (MediaRequest) MarshalJSON() ([]byte, error)     { return nil, c.Unavailable }
func (MediaAttestation) MarshalJSON() ([]byte, error) { return nil, c.Unavailable }

// PrivateMedia must authenticate a pre-issued private upload permission,
// owner, committed object and allowed usage under locks in this exact
// transaction. No network calls or external mutations. A proof is unique,
// short-lived, immutable and scoped to the exact request.
type PrivateMedia func(context.Context, *sql.Tx, MediaRequest) (MediaAttestation, error)

func (b *accountRun) attest(ctx context.Context, tx *sql.Tx, a c.Actor, purpose, ref string, version uint64) error {
	if !preferenceRef.MatchString(ref) || ref == a.Key().ID || b.check(ctx, tx, a) != nil {
		return c.Denied
	}
	req := MediaRequest{Ticket: a.Ticket, Purpose: purpose, Reference: ref, Revision: version}
	v, err := b.Media(ctx, tx, req)
	if err != nil || v.Request != req || v.Proof == [32]byte{} || v.Issued.IsZero() || v.Issued.After(a.At) ||
		!a.At.Before(v.Until) || v.Issued.Nanosecond()%1000 != 0 || v.Until.Nanosecond()%1000 != 0 ||
		b.check(ctx, tx, a) != nil {
		return c.Denied
	}
	const q = `INSERT INTO authority.private_asset_use(environment,proof,purpose,asset_hash,until_at)
 SELECT e.environment,$1::bytea,$2::text,$3::bytea,$4::timestamptz FROM authority.private_edit e
 WHERE e.environment='staging' AND e.turn=pg_current_xact_id() AND e.ticket_hash=$5 AND e.mode IS NULL
 AND e.revision=$6 AND e.observed=$7 AND e.family=$8 AND clock_timestamp()<$4`
	family := "profile"
	if purpose == "wallpaper" {
		family = "settings"
	}
	return privateWrite(ctx, tx, q, v.Proof[:], purpose, privateHash(ref), v.Until, privateHash(a.Ticket), version+1, a.At, family)
}

func (b *accountRun) avatarAccess(ctx context.Context, tx *sql.Tx, a c.Actor, old p.Person, ref string) p.AvatarAccess {
	var used atomic.Bool
	return func(owner c.Key, avatar string) bool {
		return used.CompareAndSwap(false, true) && owner == a.Key() && ref != "" && avatar == ref && ref != old.Avatar &&
			b.attest(ctx, tx, a, "avatar", ref, old.Version) == nil
	}
}

// Only the owner's exact old link can be released. Shared objects, peer
// references and historical messages are never removed by a profile edit.
func (b *accountRun) swapLink(ctx context.Context, tx *sql.Tx, a c.Actor, purpose, old, next string) error {
	const lock = `SELECT asset_hash FROM authority.private_asset_link WHERE environment='staging'
 AND account_id=$1 AND generation=$2 AND purpose=$3 FOR UPDATE`
	var digest []byte
	k := a.Key()
	err := tx.QueryRowContext(ctx, lock, k.ID, k.Generation, purpose).Scan(&digest)
	if old == "" {
		if err != sql.ErrNoRows {
			return c.Stale
		}
	} else if err != nil || !bytes.Equal(digest, privateHash(old)) {
		return c.Stale
	}
	if next != "" && (purpose == "wallpaper" || old != next) {
		const permit = `SELECT 1 FROM authority.private_asset_use WHERE environment='staging'
   AND turn=pg_current_xact_id() AND purpose=$1 AND asset_hash=$2 AND until_at>clock_timestamp()`
		var ok int
		if tx.QueryRowContext(ctx, permit, purpose, privateHash(next)).Scan(&ok) != nil || ok != 1 {
			return c.Denied
		}
	}
	if old == next {
		return nil
	}
	if old != "" {
		const unlink = `DELETE FROM authority.private_asset_link WHERE environment='staging' AND account_id=$1
   AND generation=$2 AND purpose=$3 AND asset_hash=$4`
		if err := privateWrite(ctx, tx, unlink, k.ID, k.Generation, purpose, digest); err != nil {
			return err
		}
	}
	if next == "" {
		return nil
	}
	const link = `INSERT INTO authority.private_asset_link(environment,account_id,generation,purpose,asset_hash)
  VALUES('staging',$1,$2,$3,$4)`
	return privateWrite(ctx, tx, link, k.ID, k.Generation, purpose, privateHash(next))
}
