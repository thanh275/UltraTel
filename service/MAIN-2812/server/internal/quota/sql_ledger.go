package quota

import (
	"context"
	"database/sql"
	"math"
	"reflect"
	"time"

	c "ultratel.local/chat/internal/chatcore"
	s "ultratel.local/chat/internal/storage"
)

// LedgerDDL is applied offline by the database owner.
const LedgerDDL = `CREATE TABLE IF NOT EXISTS m2.quota_books (
	environment text NOT NULL CHECK (environment <> ''),
	owner_id text NOT NULL CHECK (owner_id <> ''),
	generation bigint NOT NULL CHECK (generation > 0),
	revision bigint NOT NULL CHECK (revision BETWEEN 1 AND 9007199254740991),
	PRIMARY KEY (environment, owner_id, generation)
);
CREATE TABLE IF NOT EXISTS m2.quota_holds (
	environment text NOT NULL CHECK (environment <> ''),
	owner_id text NOT NULL CHECK (owner_id <> ''),
	generation bigint NOT NULL CHECK (generation > 0),
	hold_id text NOT NULL CHECK (hold_id <> ''),
	object_id text NOT NULL CHECK (object_id <> ''),
	kind text NOT NULL CHECK (kind IN ('image', 'video', 'voice', 'file')),
	byte_count bigint NOT NULL CHECK (byte_count > 0),
	valid_until timestamptz NOT NULL CHECK (valid_until >= TIMESTAMPTZ '0001-01-01 00:00:00+00' AND valid_until < TIMESTAMPTZ '10000-01-01 00:00:00+00'),
	until_tail smallint NOT NULL CHECK (until_tail BETWEEN 0 AND 999),
	PRIMARY KEY (environment, owner_id, generation, hold_id),
	FOREIGN KEY (environment, owner_id, generation) REFERENCES m2.quota_books (environment, owner_id, generation)
);
CREATE TABLE IF NOT EXISTS m2.quota_charges (
	environment text NOT NULL CHECK (environment <> ''),
	owner_id text NOT NULL CHECK (owner_id <> ''),
	generation bigint NOT NULL CHECK (generation > 0),
	ref_id text NOT NULL CHECK (ref_id <> ''),
	object_id text NOT NULL CHECK (object_id <> ''),
	kind text NOT NULL CHECK (kind <> ''),
	byte_count bigint NOT NULL CHECK (byte_count > 0),
	sent_at timestamptz NOT NULL CHECK (sent_at >= TIMESTAMPTZ '0001-01-01 00:00:00+00' AND sent_at < TIMESTAMPTZ '10000-01-01 00:00:00+00'),
	sent_tail smallint NOT NULL CHECK (sent_tail BETWEEN 0 AND 999),
	saved boolean NOT NULL,
	room_id text NOT NULL CHECK (room_id <> ''),
	message_id text NOT NULL CHECK (message_id <> ''),
	message_seq bigint NOT NULL CHECK (message_seq BETWEEN 1 AND 9007199254740991),
	PRIMARY KEY (environment, owner_id, generation, ref_id),
	UNIQUE (environment, room_id, message_id),
	UNIQUE (environment, room_id, ref_id),
	FOREIGN KEY (environment, owner_id, generation) REFERENCES m2.quota_books (environment, owner_id, generation)
);
CREATE INDEX IF NOT EXISTS quota_charges_room_seq_idx ON m2.quota_charges (environment, room_id, message_seq);`

// Ledger borrows the caller's transaction. The caller must roll back on any
// error and hold trusted A3 access and D1 policy checks through commit.
type Ledger struct {
	Ctx         context.Context
	Tx          *sql.Tx
	Environment string
}

func (l Ledger) checkScope(k c.Key) error {
	if l.Ctx == nil || l.Tx == nil {
		return c.Unavailable
	}
	v := reflect.ValueOf(l.Ctx)
	switch v.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Ptr, reflect.Slice:
		if v.IsNil() {
			return c.Unavailable
		}
	}
	if l.Ctx.Err() != nil {
		return c.Unavailable
	}
	if l.Environment == "" || !k.Valid() || k.Generation > math.MaxInt64 {
		return c.Invalid
	}
	return nil
}

// Create is reserved for trusted initial provisioning.
func (l Ledger) Create(k c.Key) error {
	if err := l.checkScope(k); err != nil {
		return err
	}
	result, err := l.Tx.ExecContext(l.Ctx, `INSERT INTO m2.quota_books (environment, owner_id, generation, revision)
		VALUES ($1, $2, $3, 1)`, l.Environment, k.ID, int64(k.Generation))
	if err != nil || result == nil || l.Ctx.Err() != nil {
		return c.Unavailable
	}
	n, err := result.RowsAffected()
	if err != nil || l.Ctx.Err() != nil {
		return c.Unavailable
	}
	if n != 1 {
		return c.Stale
	}
	return nil
}

func ledgerRowTime(base time.Time, tail int64) (time.Time, error) {
	base = base.UTC()
	if base.Year() < 1 || base.Year() > 9999 || base.Nanosecond()%1000 != 0 || tail < 0 || tail > 999 {
		return time.Time{}, c.Invalid
	}
	at := base.Add(time.Duration(tail))
	if at.IsZero() {
		return time.Time{}, c.Invalid
	}
	return at, nil
}

func (l Ledger) readLedgerRows(k c.Key, query string, read func(*sql.Rows) error) error {
	rows, err := l.Tx.QueryContext(l.Ctx, query, l.Environment, k.ID, int64(k.Generation))
	if err != nil {
		return c.Unavailable
	}
	for rows.Next() {
		if err = read(rows); err != nil {
			break
		}
	}
	closeErr := rows.Close()
	if rows.Err() != nil || closeErr != nil || l.Ctx.Err() != nil {
		return c.Unavailable
	}
	return err
}

func (l Ledger) Lock(a c.Actor) (Book, error) {
	if a.Authorize() != nil {
		return Book{}, c.Denied
	}
	k := a.Key()
	if err := l.checkScope(k); err != nil {
		return Book{}, err
	}
	at := a.At.UTC()
	if at.Year() < 1 || at.Year() > 9999 {
		return Book{}, c.Invalid
	}
	var revision int64
	err := l.Tx.QueryRowContext(l.Ctx, `SELECT revision FROM m2.quota_books
		WHERE environment = $1 AND owner_id = $2 AND generation = $3 FOR UPDATE`,
		l.Environment, k.ID, int64(k.Generation)).Scan(&revision)
	if l.Ctx.Err() != nil {
		return Book{}, c.Unavailable
	}
	if err == sql.ErrNoRows {
		return Book{}, c.Stale
	}
	if err != nil {
		return Book{}, c.Unavailable
	}
	if revision < 1 || revision > 9007199254740991 {
		return Book{}, c.Invalid
	}
	b := Book{Owner: k, Version: uint64(revision), Holds: make(map[string]Hold)}
	err = l.readLedgerRows(k, `SELECT ref_id, object_id, kind, byte_count, sent_at, sent_tail, saved FROM m2.quota_charges
		WHERE environment = $1 AND owner_id = $2 AND generation = $3
		ORDER BY sent_at, sent_tail, ref_id FOR UPDATE`, func(rows *sql.Rows) error {
		x := Charge{Owner: k}
		var base time.Time
		var tail int64
		if err := rows.Scan(&x.Ref, &x.Object, &x.Kind, &x.Bytes, &base, &tail, &x.Saved); err != nil {
			return c.Unavailable
		}
		sent, err := ledgerRowTime(base, tail)
		if err != nil {
			return err
		}
		x.Sent = sent
		b.Charges = append(b.Charges, x)
		return nil
	})
	if err != nil {
		return Book{}, err
	}
	err = l.readLedgerRows(k, `SELECT hold_id, object_id, kind, byte_count, valid_until, until_tail FROM m2.quota_holds
		WHERE environment = $1 AND owner_id = $2 AND generation = $3
		ORDER BY hold_id FOR UPDATE`, func(rows *sql.Rows) error {
		h := Hold{Owner: k}
		var base time.Time
		var tail int64
		if err := rows.Scan(&h.ID, &h.Object, &h.Kind, &h.Bytes, &base, &tail); err != nil {
			return c.Unavailable
		}
		until, err := ledgerRowTime(base, tail)
		if err != nil {
			return err
		}
		if _, exists := b.Holds[h.ID]; exists {
			return c.Invalid
		}
		h.Until = until
		b.Holds[h.ID] = h
		return nil
	})
	if err != nil {
		return Book{}, err
	}
	if err := validateLedgerSnapshot(b, at); err != nil {
		return Book{}, err
	}
	if l.Ctx.Err() != nil {
		return Book{}, c.Unavailable
	}
	return b, nil
}

// Mirror the structural invariants of Book.count without inventing a policy.
func validateLedgerSnapshot(b Book, at time.Time) error {
	refs := make(map[string]bool)
	objects := make(map[string]Charge)
	var total int64
	for _, x := range b.Charges {
		if x.Owner != b.Owner || x.Ref == "" || refs[x.Ref] || x.Object == "" || x.Kind == "" || x.Bytes < 1 || x.Sent.IsZero() || x.Sent.After(at) {
			return c.Invalid
		}
		refs[x.Ref] = true
		if prev, ok := objects[x.Object]; ok {
			if prev.Bytes != x.Bytes || prev.Kind != x.Kind {
				return c.Stale
			}
			continue
		}
		objects[x.Object] = x
		var err error
		total, err = sum(total, x.Bytes)
		if err != nil {
			return err
		}
	}
	pending := make(map[string]bool)
	for id, h := range b.Holds {
		if id == "" || id != h.ID || h.Owner != b.Owner || h.Object == "" || !allowed(h.Kind) || h.Bytes < 1 || h.Bytes > s.MaxFile || h.Until.IsZero() {
			return c.Invalid
		}
		if !h.Until.After(at) {
			continue
		}
		if pending[h.Object] {
			return c.Stale
		}
		pending[h.Object] = true
		if prev, ok := objects[h.Object]; ok {
			if prev.Bytes != h.Bytes || prev.Kind != h.Kind {
				return c.Stale
			}
			continue
		}
		var err error
		total, err = sum(total, h.Bytes)
		if err != nil {
			return err
		}
	}
	return nil
}
