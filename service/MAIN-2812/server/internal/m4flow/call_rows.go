package m4flow

import (
	"context"
	"database/sql"
	"math"

	c "ultratel.local/chat/internal/chatcore"
)

const CallRowsDDL = `
CREATE SCHEMA IF NOT EXISTS m4;
CREATE TABLE IF NOT EXISTS m4.writer (
    singleton boolean PRIMARY KEY CHECK (singleton),
    revision bigint NOT NULL CHECK (revision >= 0),
    sequence bigint NOT NULL CHECK (sequence >= 0)
);
INSERT INTO m4.writer (singleton, revision, sequence)
VALUES (true, 0, 0) ON CONFLICT (singleton) DO NOTHING;
CREATE TABLE IF NOT EXISTS m4.operations (
    actor text NOT NULL CHECK (actor <> ''),
    generation bigint NOT NULL CHECK (generation > 0),
    operation_id text NOT NULL CHECK (operation_id <> ''),
    kind text NOT NULL CHECK (kind <> ''),
    resource text NOT NULL,
    binding text NOT NULL CHECK (binding <> ''),
    event_id text NOT NULL CHECK (event_id <> ''),
    sequence bigint NOT NULL CHECK (sequence >= 0),
    accepted_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (actor, generation, operation_id)
);
`

type writerMark struct {
	revision, sequence uint64
}

// The caller owns the serializable transaction and must abort it on any error.
func lockWriter(ctx context.Context, tx *sql.Tx) (writerMark, error) {
	if tx == nil {
		return writerMark{}, c.Unavailable
	}
	var revision, sequence int64
	err := tx.QueryRowContext(ctx, `SELECT revision, sequence FROM m4.writer WHERE singleton = true FOR UPDATE`).Scan(&revision, &sequence)
	if err != nil {
		return writerMark{}, err
	}
	if revision < 0 || sequence < 0 {
		return writerMark{}, c.Stale
	}
	return writerMark{uint64(revision), uint64(sequence)}, nil
}

func (m writerMark) advance(ctx context.Context, tx *sql.Tx, cmd c.Command, seq uint64, event string) (writerMark, error) {
	if tx == nil {
		return writerMark{}, c.Unavailable
	}
	if seq < m.sequence || seq > math.MaxInt64 || m.revision >= math.MaxInt64 {
		return writerMark{}, c.Stale
	}
	if !cmd.Actor.Valid() || cmd.Actor.Generation > math.MaxInt64 || cmd.ID == "" || cmd.Kind == "" || cmd.ContentBinding == "" || event == "" {
		return writerMark{}, c.Invalid
	}
	result, err := tx.ExecContext(ctx, `INSERT INTO m4.operations
		(actor, generation, operation_id, kind, resource, binding, event_id, sequence)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8) ON CONFLICT DO NOTHING`,
		cmd.Actor.ID, int64(cmd.Actor.Generation), cmd.ID, cmd.Kind, cmd.Resource, cmd.ContentBinding, event, int64(seq))
	if err != nil {
		return writerMark{}, err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return writerMark{}, err
	}
	if n != 1 {
		return writerMark{}, c.Stale
	}
	result, err = tx.ExecContext(ctx, `UPDATE m4.writer SET revision = revision + 1, sequence = $1
		WHERE singleton = true AND revision = $2 AND sequence = $3`,
		int64(seq), int64(m.revision), int64(m.sequence))
	if err != nil {
		return writerMark{}, err
	}
	n, err = result.RowsAffected()
	if err != nil {
		return writerMark{}, err
	}
	if n != 1 {
		return writerMark{}, c.Stale
	}
	return writerMark{m.revision + 1, seq}, nil
}
