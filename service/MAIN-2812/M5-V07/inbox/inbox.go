// Package inbox binds the official one-way inbox to the N1 and D1 stores.
// Not an HTTP handler. The caller must already hold a verified device ticket.
package inbox

import (
	"context"
	"database/sql"
	"regexp"
	"time"
	"ultratel.local/chat/internal/admin"
	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
	d "ultratel.local/chat/m5delivery"
)

var token = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,96}$`)
var actionID = regexp.MustCompile(`^[0-9a-f]{32}$`)
var sha = regexp.MustCompile(`^[0-9a-f]{64}$`)

// LockOfficial loads the current registry, policy epoch at issue, and official
// seat from A3 in this tx. Never build a scope from a request or a cached grant.
// The implementation must lock the account before the seat. No network I/O.
type Authority interface {
	LockOfficial(context.Context, *sql.Tx, devices.Ticket) (d.Scope, error)
}

// A stage is never a receipt. Do not place it on a public or device channel.
type Stage struct {
	Event             admin.Event
	Reference, Digest string
	At                time.Time
}

// Constrain the work to one authenticated recipient. No ACL for another user,
// no general search of the private outbox, and no history for a later generation.
func locked(ctx context.Context, tx *sql.Tx, s admin.Service, a Authority, t devices.Ticket) (d.Scope, error) {
	var rev int64
	if tx.QueryRowContext(ctx, `SELECT revision FROM d1.control WHERE singleton AND environment=$1 FOR UPDATE`, s.Environment).Scan(&rev) != nil || rev <= 0 || rev > 9007199254740991 {
		return d.Scope{}, c.Unavailable
	}
	v, err := a.LockOfficial(ctx, tx, t)
	if err != nil || v.Actor.Ticket != t || v.Room.Kind != c.Official || !token.MatchString(v.Room.ID) {
		return d.Scope{}, c.Denied
	}
	v.Actor.At = time.Now().UTC()
	if d.CheckRoom(ctx, tx, s, v) != nil {
		return d.Scope{}, c.Denied
	}
	return v, nil
}

func readStage(ctx context.Context, tx *sql.Tx, env, id string, k c.Key) (Stage, error) {
	z := Stage{Event: admin.Event{ID: id, Environment: env, Recipient: k}}
	e := &z.Event
	err := tx.QueryRowContext(ctx, `SELECT reference,payload_sha,topic,target,revision,created,staged FROM n1.inbox
 WHERE environment=$1 AND id=$2 AND recipient=$3 AND generation=$4`, env, id, k.ID, k.Generation).Scan(&z.Reference, &z.Digest, &e.Topic, &e.Target, &e.Revision, &e.Created, &z.At)
	if err != nil {
		return Stage{}, err
	}
	e.Created = e.Created.UTC()
	z.At = z.At.UTC()
	if !sha.MatchString(z.Reference) || !sha.MatchString(z.Digest) || e.Revision <= 0 || e.Revision > 9007199254740991 || e.Created.IsZero() || z.At.Before(e.Created) || z.At.After(time.Now()) || !(e.Topic == "notice.one" && e.Target == k.ID || e.Topic == "notice.all" && e.Target == "system") {
		return Stage{}, c.Stale
	}
	return z, nil
}

// insert binds the projection and seen marker in a single row. The original
// reviewed translation pair remains exclusively in the controlled D1 store.
func insert(ctx context.Context, tx *sql.Tx, p d.Projection) (Stage, error) {
	e := p.Event
	k := e.Recipient
	result, err := tx.ExecContext(ctx, `INSERT INTO n1.inbox(environment,id,recipient,generation,reference,payload_sha,topic,target,revision,created)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`, e.Environment, e.ID, k.ID, k.Generation, p.Notice.ID, p.PayloadSHA256, e.Topic, e.Target, e.Revision, e.Created)
	if err != nil {
		return Stage{}, c.Unavailable
	}
	n, err := result.RowsAffected()
	if err != nil || n != 1 {
		return Stage{}, c.Stale
	}
	z, err := readStage(ctx, tx, e.Environment, e.ID, k)
	if err != nil || z.Event != e || z.Reference != p.Notice.ID || z.Digest != p.PayloadSHA256 {
		return Stage{}, c.Stale
	}
	return z, nil
}

// StageNotice only stages an immutable reference. On ambiguous commit, retry the
// same composite key. The returned bool is new vs existing, not a delivery flag.
func StageNotice(ctx context.Context, s admin.Service, a Authority, t devices.Ticket, id string) (Stage, bool, error) {
	if ctx.Err() != nil || s.DB == nil || s.Trust == nil || a == nil || !token.MatchString(s.Environment) || !actionID.MatchString(id) || !t.Scope.Valid() || t.Session == "" || t.Epoch == 0 {
		return Stage{}, false, c.Denied
	}
	tx, err := s.DB.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return Stage{}, false, c.Unavailable
	}
	defer tx.Rollback()
	v, err := locked(ctx, tx, s, a, t)
	if err != nil {
		return Stage{}, false, err
	}
	k := v.Actor.Key()
	z, err := readStage(ctx, tx, s.Environment, id, k)
	fresh := err == sql.ErrNoRows
	if fresh {
		// The absence check is for exactly this tuple under the singleton lock; it
		// is the entire authoritative seen set for this one candidate, not a cache.
		p, ok, e := d.ProjectNotice(ctx, tx, s, v, id, make(map[string]bool))
		if e != nil || !ok || p.Event.Recipient != k || p.Event.ID != id || p.Event.Environment != s.Environment {
			return Stage{}, false, c.Denied
		}
		z, err = insert(ctx, tx, p)
	}
	if err != nil {
		return Stage{}, false, c.Unavailable
	}
	v.Actor.At = time.Now().UTC()
	if ctx.Err() != nil || d.CheckRoom(ctx, tx, s, v) != nil {
		return Stage{}, false, c.Denied
	}
	if tx.Commit() != nil {
		return Stage{}, false, c.Unavailable
	}
	return z, fresh, nil
}
