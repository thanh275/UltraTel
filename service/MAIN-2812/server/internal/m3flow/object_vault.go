package m3flow

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"time"

	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
)

type objectCipher func(context.Context, []byte, []byte) ([]byte, error)

// SQLObjects is pinned once by the trusted host. No request, credential,
// open transaction or mutable upload state is retained between operations.
type SQLObjects struct {
	rooms      RoomRows
	reads      ObjectReadRows
	seal, open objectCipher
	live       func(context.Context) bool
	session    func(context.Context, devices.Ticket) bool
}

func NewSQLObjects(rooms RoomRows, reads ObjectReadRows, seal, open objectCipher,
	live func(context.Context) bool, session func(context.Context, devices.Ticket) bool) (*SQLObjects, error) {
	if !rooms.Configured() || rooms.Environment != "staging" || reads.Lock == nil || !transferClean(reads.Zone) ||
		seal == nil || open == nil || live == nil || session == nil {
		return nil, c.Unavailable
	}
	return &SQLObjects{rooms: rooms, reads: reads, seal: seal, open: open, live: live, session: session}, nil
}

func (v *SQLObjects) active(ctx context.Context) bool {
	return v != nil && !nilObjectDependency(ctx) && ctx.Err() == nil && v.live != nil && v.live(ctx) && ctx.Err() == nil
}

// Current can also run inside the library wrapper while a serializable
// caller owns locks. Its probe must be non-locking. Every actual operation
// additionally authenticates the exact ticket under the caller's locks.
func (v *SQLObjects) Current(ctx context.Context, t devices.Ticket) bool {
	return v.active(ctx) && t.Scope.Valid() && t.Epoch > 0 && t.Session != "" && v.session(ctx, t) && v.active(ctx)
}

func (v *SQLObjects) check(ctx context.Context, tx *sql.Tx, a c.Actor) (c.Actor, error) {
	if !v.active(ctx) || tx == nil || !validSession(a) {
		return c.Actor{}, c.Denied
	}
	if err := v.rooms.authorize(ctx, tx, a.Key(), ""); err != nil {
		return c.Actor{}, err
	}
	fresh, err := v.rooms.refresh(ctx, tx, a)
	if err != nil || !v.active(ctx) {
		return c.Actor{}, c.Denied
	}
	return fresh, nil
}

func earlierObjectTime(a, b time.Time) time.Time {
	if a.IsZero() || !b.IsZero() && b.Before(a) {
		return b
	}
	return a
}

// Only for standalone issuer, result and consumption operations. The
// command writer and library always borrow their existing transactions.
func (v *SQLObjects) within(ctx context.Context, t devices.Ticket, fn func(*sql.Tx, c.Actor) (time.Time, error)) error {
	return v.withinObject(ctx, t, false, fn)
}

func (v *SQLObjects) withinObject(ctx context.Context, t devices.Ticket, handoff bool, fn func(*sql.Tx, c.Actor) (time.Time, error)) error {
	if !v.active(ctx) || !t.Scope.Valid() || t.Session == "" || t.Epoch == 0 {
		return c.Denied
	}
	var tx *sql.Tx
	var err error
	options := &sql.TxOptions{Isolation: sql.LevelSerializable}
	if handoff {
		// Acquire with the caller's deadline. Only the lifetime of the
		// authorization locks must outlive cancellation during synchronous
		// gateway use. No worker or detached query is started.
		conn, e := v.rooms.DB.Conn(ctx)
		if e != nil {
			return c.Unavailable
		}
		defer conn.Close()
		if ctx.Err() != nil {
			return c.Denied
		}
		tx, err = conn.BeginTx(context.WithoutCancel(ctx), options)
	} else {
		tx, err = v.rooms.DB.BeginTx(ctx, options)
	}
	if err != nil {
		return c.Unavailable
	}
	defer tx.Rollback()
	if !v.active(ctx) {
		return c.Denied
	}
	if _, err = v.rooms.control(ctx, tx); err != nil {
		return err
	}
	a, err := v.rooms.Current(ctx, tx, t)
	if err != nil || a.Ticket != t || !validSession(a) {
		return c.Denied
	}
	a, err = v.check(ctx, tx, a)
	if err != nil {
		return err
	}
	until, err := fn(tx, a)
	if err != nil {
		return err
	}
	fresh, err := v.check(ctx, tx, a)
	if err != nil || !until.IsZero() && !until.After(fresh.At) || ctx.Err() != nil {
		return c.Denied
	}
	if tx.Commit() != nil || !v.active(ctx) || !until.IsZero() && !until.After(time.Now()) {
		return c.Unavailable
	}
	return nil
}

func (v *SQLObjects) aad(purpose, key string, scope []byte) []byte {
	raw, _ := json.Marshal([]any{"authority.object_store.v1", v.rooms.Environment, v.reads.Zone, purpose, key, scope})
	return raw
}

func (v *SQLObjects) protect(ctx context.Context, aad []byte, value any) ([]byte, error) {
	if !v.active(ctx) || len(aad) == 0 || len(aad) > 4096 {
		return nil, c.Unavailable
	}
	raw, err := json.Marshal(value)
	defer clear(raw)
	if err != nil || len(raw) == 0 || len(raw) > 4<<20 {
		return nil, c.Invalid
	}
	sealed, err := v.seal(ctx, aad, raw)
	if err != nil || len(sealed) < 33 || len(sealed) > (4<<20)+32 || bytes.Equal(raw, sealed) || !v.active(ctx) {
		return nil, c.Unavailable
	}
	return sealed, nil
}
func (v *SQLObjects) reveal(ctx context.Context, aad, body []byte, out any) error {
	if !v.active(ctx) || len(aad) == 0 || len(aad) > 4096 || len(body) < 33 || len(body) > (4<<20)+32 {
		return c.Denied
	}
	raw, err := v.open(ctx, aad, body)
	defer clear(raw)
	if err != nil || len(raw) == 0 || len(raw) > 4<<20 || bytes.Equal(raw, body) || json.Unmarshal(raw, out) != nil {
		return c.Denied
	}
	canonical, err := json.Marshal(out)
	defer clear(canonical)
	if err != nil || !bytes.Equal(canonical, raw) || !v.active(ctx) {
		return c.Denied
	}
	return nil
}

type objectArtifact struct {
	Event string
	Until time.Time
	Value json.RawMessage
}

func (v *SQLObjects) save(ctx context.Context, tx *sql.Tx, a c.Actor, purpose, key, event string, until time.Time, value any) error {
	scope, err := readScopeHash(a.Ticket)
	if err != nil || key == "" || !validSession(a) {
		return c.Denied
	}
	return v.insert(ctx, tx, scope, purpose, key, event, until, value)
}

func (v *SQLObjects) insert(ctx context.Context, tx *sql.Tx, scope []byte, purpose, key, event string, until time.Time, value any) error {
	raw, err := json.Marshal(value)
	defer clear(raw)
	if err != nil || len(scope) != 32 || len(raw) > 4<<20 {
		return c.Invalid
	}
	until = until.UTC().Truncate(time.Microsecond)
	body, err := v.protect(ctx, v.aad(purpose, key, scope), objectArtifact{event, until, raw})
	if err != nil {
		return err
	}
	var expiration any
	if !until.IsZero() {
		expiration = until
	}
	return roomExec(ctx, tx, `INSERT INTO authority.object_artifact
 (environment,zone,purpose,handle,scope_hash,sealed,event_id,until_at)
 SELECT $1,$2,$3,$4,$5,$6,NULLIF($7,''),$8::timestamptz
 WHERE $8::timestamptz IS NULL OR $8::timestamptz>clock_timestamp()`,
		v.rooms.Environment, v.reads.Zone, purpose, key, scope, body, event, expiration)
}

func (v *SQLObjects) load(ctx context.Context, tx *sql.Tx, a c.Actor, purpose, key, event string, out any, consume bool) (time.Time, error) {
	return v.loadArtifact(ctx, tx, a, purpose, key, event, out, consume, false)
}

// Only the continuation holding the freshly consumed put grant may
// validate a spent artifact. Ordinary reads always require UNUSED.
func (v *SQLObjects) loadArtifact(ctx context.Context, tx *sql.Tx, a c.Actor, purpose, key, event string, out any, consume, spent bool) (time.Time, error) {
	if spent && (consume || purpose != "put" || event == "") {
		return time.Time{}, c.Denied
	}
	var none time.Time
	scope, err := readScopeHash(a.Ticket)
	if err != nil || !validSession(a) || key == "" {
		return none, c.Denied
	}
	var sealed []byte
	var expiry sql.NullTime
	err = tx.QueryRowContext(ctx, `SELECT sealed,until_at FROM authority.object_artifact WHERE environment=$1 AND zone=$2
 AND purpose=$3 AND handle=$4 AND scope_hash=$5 AND COALESCE(event_id,'')=$6
 AND (used_at IS NOT NULL)=$7 AND (NOT $7 OR used_at<=clock_timestamp())
 AND (until_at IS NULL OR until_at>clock_timestamp()) FOR UPDATE`,
		v.rooms.Environment, v.reads.Zone, purpose, key, scope, event, spent).Scan(&sealed, &expiry)
	if err == sql.ErrNoRows {
		return none, c.Denied
	}
	if err != nil {
		return none, c.Unavailable
	}
	var record objectArtifact
	if err = v.reveal(ctx, v.aad(purpose, key, scope), sealed, &record); err != nil {
		return none, err
	}
	defer clear(record.Value)
	if record.Event != event || expiry.Valid == record.Until.IsZero() || !record.Until.Equal(expiry.Time) ||
		expiry.Valid && !record.Until.After(a.At) || json.Unmarshal(record.Value, out) != nil {
		return none, c.Denied
	}
	canonical, err := json.Marshal(out)
	defer clear(canonical)
	if err != nil || !bytes.Equal(canonical, record.Value) {
		return none, c.Denied
	}
	if consume {
		err = roomExec(ctx, tx, `UPDATE authority.object_artifact SET used_at=clock_timestamp()
 WHERE environment=$1 AND zone=$2 AND purpose=$3 AND handle=$4 AND scope_hash=$5 AND sealed=$6
 AND used_at IS NULL AND until_at>clock_timestamp()`, v.rooms.Environment, v.reads.Zone, purpose, key, scope, sealed)
		if err != nil {
			return none, err
		}
	}
	return record.Until, nil
}
