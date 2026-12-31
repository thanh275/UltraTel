package sync

import (
	"context"
	"database/sql"
	"math"
	"strings"

	c "ultratel.local/chat/internal/chatcore"
)

const DraftRowsDDL = `CREATE TABLE IF NOT EXISTS m2.drafts (
	owner_id text NOT NULL CHECK (btrim(owner_id) <> ''),
	generation bigint NOT NULL CHECK (generation > 0),
	room text NOT NULL CHECK (btrim(room) <> ''),
	revision bigint NOT NULL CHECK (revision > 0),
	text_ref text NOT NULL,
	ref_version bigint NOT NULL,
	PRIMARY KEY (owner_id, generation, room),
	CHECK ((text_ref = '' AND ref_version = 0) OR
	       (btrim(text_ref) <> '' AND ref_version > 0))
);`

// DraftRows uses the caller's SERIALIZABLE transaction.
type DraftRows struct {
	Ctx context.Context
	Tx  *sql.Tx
}

func (s DraftRows) check(a c.Actor, room string) error {
	if s.Ctx == nil || s.Ctx.Err() != nil || s.Tx == nil {
		return c.Unavailable
	}
	if a.Authorize() != nil {
		return c.Denied
	}
	k := a.Key()
	if strings.TrimSpace(k.ID) == "" || k.Generation > math.MaxInt64 || strings.TrimSpace(room) == "" {
		return c.Invalid
	}
	return nil
}

func (s DraftRows) Draft(a c.Actor, room string) (Draft, error) {
	if err := s.check(a, room); err != nil {
		return Draft{}, err
	}
	k := a.Key()
	var revision, version int64
	var ref string
	err := s.Tx.QueryRowContext(s.Ctx, `SELECT revision, text_ref, ref_version
		FROM m2.drafts WHERE owner_id = $1 AND generation = $2 AND room = $3
		FOR UPDATE`, k.ID, int64(k.Generation), room).Scan(&revision, &ref, &version)
	if err == sql.ErrNoRows {
		return Draft{}, nil
	}
	if err != nil {
		return Draft{}, c.Unavailable
	}
	if revision <= 0 || version < 0 || (ref == "") != (version == 0) {
		return Draft{}, c.Invalid
	}
	d := Draft{Owner: k, Room: room, Revision: uint64(revision)}
	if ref != "" {
		if strings.TrimSpace(ref) == "" {
			return Draft{}, c.Invalid
		}
		d.Text = c.Sealed{Ref: ref, Purpose: "draft_text", Room: room, Author: k, Version: uint64(version)}
	}
	return d, nil
}

func (s DraftRows) WriteDraft(a c.Actor, next Draft) error {
	if err := s.check(a, next.Room); err != nil {
		return err
	}
	k := a.Key()
	if next.Owner != k {
		return c.Denied
	}
	if next.Revision == 0 || next.Revision > math.MaxInt64 || next.Text.Version > math.MaxInt64 {
		return c.Invalid
	}
	if next.Text != (c.Sealed{}) && (!next.Text.Bound(k, next.Room, "draft_text") || strings.TrimSpace(next.Text.Ref) == "") {
		return c.Invalid
	}
	var result sql.Result
	var err error
	if next.Revision == 1 {
		result, err = s.Tx.ExecContext(s.Ctx, `INSERT INTO m2.drafts
			(owner_id, generation, room, revision, text_ref, ref_version)
			VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT DO NOTHING`,
			k.ID, int64(k.Generation), next.Room, int64(next.Revision), next.Text.Ref, int64(next.Text.Version))
	} else {
		result, err = s.Tx.ExecContext(s.Ctx, `UPDATE m2.drafts
			SET revision = $4, text_ref = $5, ref_version = $6
			WHERE owner_id = $1 AND generation = $2 AND room = $3 AND revision = $7`,
			k.ID, int64(k.Generation), next.Room, int64(next.Revision), next.Text.Ref, int64(next.Text.Version), int64(next.Revision-1))
	}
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
	return nil
}
