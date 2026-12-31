package messages

import (
	"context"
	"database/sql"
	"math"

	c "ultratel.local/chat/internal/chatcore"
)

const MessageRowsDDL = `CREATE TABLE IF NOT EXISTS m2.message_rows (
	room text NOT NULL CHECK (room <> ''),
	id text NOT NULL CHECK (id <> ''),
	seq bigint NOT NULL CHECK (seq > 0),
	revision bigint NOT NULL CHECK (revision > 0),
	encoded bytea NOT NULL CHECK (octet_length(encoded) > 0),
	PRIMARY KEY (room, id),
	UNIQUE (room, seq)
);`

// MessageRows uses the caller's transaction. Access and policy checks belong to m3flow.
type MessageRows struct {
	Ctx context.Context
	Tx  *sql.Tx
}

func (r MessageRows) Load(room, id string) (Message, error) {
	if r.Ctx == nil || r.Tx == nil || r.Ctx.Err() != nil {
		return Message{}, c.Unavailable
	}
	if room == "" || id == "" {
		return Message{}, c.Invalid
	}
	var seq, revision int64
	var encoded []byte
	err := r.Tx.QueryRowContext(r.Ctx, `SELECT seq, revision, encoded FROM m2.message_rows
		WHERE room = $1 AND id = $2 FOR UPDATE`, room, id).Scan(&seq, &revision, &encoded)
	if err == sql.ErrNoRows {
		return Message{}, c.Stale
	}
	if err != nil {
		return Message{}, c.Unavailable
	}
	m, err := decodeRow(encoded)
	if err != nil || seq <= 0 || revision <= 0 || m.Room != room || m.ID != id ||
		m.Seq != uint64(seq) || m.Version != uint64(revision) {
		return Message{}, c.Invalid
	}
	return m, nil
}

func (r MessageRows) Store(expected uint64, m Message) error {
	if r.Ctx == nil || r.Tx == nil || r.Ctx.Err() != nil {
		return c.Unavailable
	}
	if m.Seq == 0 || m.Seq > math.MaxInt64 || m.Version == 0 || m.Version > math.MaxInt64 {
		return c.Invalid
	}
	if expected >= math.MaxInt64 || m.Version != expected+1 {
		return c.Stale
	}
	if expected == 0 && (m.Removed || m.Expired) {
		return c.Denied
	}
	encoded, err := encodeRow(m)
	if err != nil {
		return c.Invalid
	}
	var result sql.Result
	if expected == 0 {
		result, err = r.Tx.ExecContext(r.Ctx, `INSERT INTO m2.message_rows (room, id, seq, revision, encoded)
			VALUES ($1, $2, $3, $4, $5) ON CONFLICT DO NOTHING`,
			m.Room, m.ID, int64(m.Seq), int64(m.Version), encoded)
	} else {
		prior, loadErr := r.Load(m.Room, m.ID)
		if loadErr != nil {
			return loadErr
		}
		if prior.Version != expected || prior.Seq != m.Seq {
			return c.Stale
		}
		if prior.Expired || prior.Removed && !m.Removed && !m.Expired {
			return c.Denied
		}
		if !m.Expired && !prior.Sent.Equal(m.Sent) {
			return c.Invalid
		}
		if !m.Removed && !m.Expired && (prior.Author != m.Author || prior.ClientID != m.ClientID || prior.Kind != m.Kind) {
			return c.Invalid
		}
		result, err = r.Tx.ExecContext(r.Ctx, `UPDATE m2.message_rows SET revision = $4, encoded = $5
			WHERE room = $1 AND id = $2 AND seq = $3 AND revision = $6`,
			m.Room, m.ID, int64(m.Seq), int64(m.Version), encoded, int64(expected))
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
