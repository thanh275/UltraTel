package m3flow

import (
	"database/sql"
	"regexp"
	"time"

	c "ultratel.local/chat/internal/chatcore"
)

const (
	inboxPurpose    = "inbox"
	peekPurpose     = "preview"
	threadPurpose   = "history"
	searchPurpose   = "search"
	globalPurpose   = "catalog"
	officialPurpose = "official"
)

var messageToken = regexp.MustCompile("^[a-f0-9]{48}$")

// Offsets remain inside the authenticated vault. sy.Cursor and Resume
// include a live session; they are reconstructed, never persisted.
type pageBoundary struct {
	Limit                    int
	Anchor                   string
	Before, Version, Catalog uint64
	Created                  time.Time
	Snapshot                 [32]byte
}
type viewBinding struct {
	Ref, Kind, Subject    string
	Revision, RoomVersion uint64
	Image                 [32]byte
}
type messagePermit struct {
	Purpose, Room string
	Owner         c.Key
	Issued, Until time.Time
	Page          pageBoundary
	View          viewBinding
}

func (r *messageRead) put(p messagePermit) (string, error) {
	var none string
	token, err := c.NewEventID()
	if err != nil || !messageToken.MatchString(token) {
		return none, c.Unavailable
	}
	p.Owner = r.actor.Key()
	p.Issued = r.actor.At.UTC().Truncate(time.Microsecond)
	p.Until = r.until
	cursor := p.Page.Limit > 0
	if cursor == (p.View.Ref != "") || !p.Until.After(r.latest) {
		return none, c.Stale
	}
	aad := r.service.aad("private-read", []any{token, p.Purpose, cursor, r.scope, r.witness})
	body, err := r.service.vault.protect(r.ctx, aad, p)
	if err != nil {
		return none, err
	}
	const q = `INSERT INTO authority.private_read(environment,handle,purpose,is_cursor,scope_hash,owner_id,generation,room_id,issued_at,until_at,sealed)
 SELECT $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11 WHERE $10::timestamptz>clock_timestamp() AND $9::timestamptz<=clock_timestamp()`
	if err = roomExec(r.ctx, r.tx, q, r.service.rooms.Environment, token, p.Purpose, cursor, r.scope[:], p.Owner.ID, p.Owner.Generation, p.Room, p.Issued, p.Until, body); err != nil {
		return none, err
	}
	return token, nil
}

func (r *messageRead) permit(token, purpose string, cursor, consume bool) (messagePermit, error) {
	var none, p messagePermit
	if !messageToken.MatchString(token) {
		return none, c.Invalid
	}
	k := r.actor.Key()
	var body []byte
	var issued, end time.Time
	var id string
	const q = `SELECT room_id,issued_at,until_at,sealed FROM authority.private_read
 WHERE environment=$1 AND handle=$2 AND purpose=$3 AND is_cursor=$4 AND scope_hash=$5
 AND owner_id=$6 AND generation=$7 AND retired_at IS NULL AND until_at>clock_timestamp() FOR UPDATE`
	err := r.tx.QueryRowContext(r.ctx, q, r.service.rooms.Environment, token, purpose, cursor, r.scope[:], k.ID, k.Generation).Scan(&id, &issued, &end, &body)
	if err == sql.ErrNoRows {
		return none, c.Stale
	}
	if err != nil {
		return none, c.Unavailable
	}
	aad := r.service.aad("private-read", []any{token, purpose, cursor, r.scope, r.witness})
	if err = r.service.vault.reveal(r.ctx, aad, body, &p); err != nil {
		return none, err
	}
	if p.Owner != k || p.Purpose != purpose || p.Room != id || !p.Issued.Equal(issued) || issued.After(r.actor.At) ||
		!p.Until.Equal(end) || !end.After(r.latest) || (p.Page.Limit > 0) != cursor || (p.View.Ref != "") == cursor {
		return none, c.Stale
	}
	r.capTime(end)
	if consume {
		const spend = `UPDATE authority.private_read SET retired_at=clock_timestamp()
 WHERE environment=$1 AND handle=$2 AND scope_hash=$3 AND retired_at IS NULL AND until_at>clock_timestamp()`
		if err = roomExec(r.ctx, r.tx, spend, r.service.rooms.Environment, token, r.scope[:]); err != nil {
			return none, err
		}
	}
	return p, nil
}
