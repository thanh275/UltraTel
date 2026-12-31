package inbox

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"database/sql"
	"time"

	"ultratel.local/chat/internal/admin"
	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
	d "ultratel.local/chat/m5delivery"
	r "ultratel.local/chat/m5runtime"
)

// CanonicalStore holds A3 sessions (including the epoch at issue) and the
// actual one-person official room. Neither method may wait on a remote peer.
// Both must keep their row locks in tx. Missing, expired or ambiguous => error.
type CanonicalStore interface {
	LockSession(context.Context, *sql.Tx, string, c.Key, string) (devices.Registry, int64, error)
	LockSeat(context.Context, *sql.Tx, string, c.Key) (c.Room, error)
}

type OfficialAccess struct {
	Environment string
	Store       CanonicalStore
}

var _ Authority = OfficialAccess{}

// Called after the D1 singleton. Never issue a new session on unlock.
func (a OfficialAccess) LockOfficial(ctx context.Context, tx *sql.Tx, t devices.Ticket) (d.Scope, error) {
	var none d.Scope
	if tx == nil || ctx.Err() != nil || a.Store == nil || !token.MatchString(a.Environment) || !t.Scope.Valid() || !token.MatchString(t.Scope.Account) || t.Session == "" || t.Epoch == 0 {
		return none, c.Denied
	}
	k := c.Key{ID: t.Scope.Account, Generation: t.Scope.Generation}
	var current int64
	const q = `SELECT a.epoch FROM d1.accounts a JOIN d1.control p ON p.singleton AND p.environment=$1
 WHERE a.id=$2 AND a.generation=$3 AND a.status='active' FOR SHARE OF a`
	if tx.QueryRowContext(ctx, q, a.Environment, k.ID, k.Generation).Scan(&current) != nil || current <= 0 {
		return none, c.Denied
	}
	registry, issued, err := a.Store.LockSession(ctx, tx, a.Environment, k, t.Scope.Device)
	if err != nil || issued != current || !registry.Authorize(t, time.Now().UTC()) {
		return none, c.Denied
	}
	room, err := a.Store.LockSeat(ctx, tx, a.Environment, k)
	if err != nil || room.Kind != c.Official || !token.MatchString(room.ID) {
		return none, c.Denied
	}
	actor := c.Actor{Ticket: t, Registry: registry.Copy(), At: time.Now().UTC()}
	seat, ok := room.Seat(k)
	if !ok || seat.MaySend || room.Check(actor) != nil || ctx.Err() != nil {
		return none, c.Denied
	}
	room.Members = map[c.Key]c.Seat{k: seat}
	return d.Scope{Actor: actor, Room: room, AccountEpoch: issued}, nil
}

// Private in-process boundary, never a wire DTO. ResolveNotice must match the
// authenticated session and check current authority at the durable effect, not
// trust this earlier projection. It must atomically deduplicate the *recipient*
// tuple and return its original signed terminal proof on every replay. No
// callbacks under a DB lock. No forwarding tickets or private proofs to push.
type NoticeReceiver interface {
	ResolveNotice(context.Context, devices.Ticket, Stage, d.Projection) (r.Final, []byte, error)
}

type NoticeRelay struct {
	Reader, Settlement admin.Service
	Authority          OfficialAccess
	Pins               r.ReceiptPins
	Receiver           NoticeReceiver
}

// Reader and the private D1 settlement role use independent pools on the same
// per-environment store. The signer is separate from both. Validate before I/O.
func (l NoticeRelay) ready() bool {
	p := l.Pins
	if l.Reader.DB == nil || l.Settlement.DB == nil || l.Reader.DB == l.Settlement.DB || l.Reader.Trust == nil || l.Settlement.Trust == nil || l.Authority.Store == nil || l.Receiver == nil || !token.MatchString(p.Environment) || l.Reader.Environment != p.Environment || l.Settlement.Environment != p.Environment || l.Authority.Environment != p.Environment {
		return false
	}
	for _, key := range []ed25519.PublicKey{p.Notice, p.Control, p.Mac} {
		if len(key) != ed25519.PublicKeySize || bytes.Equal(key, make([]byte, ed25519.PublicKeySize)) {
			return false
		}
	}
	return !bytes.Equal(p.Control, p.Notice) && !bytes.Equal(p.Control, p.Mac) && !bytes.Equal(p.Notice, p.Mac)
}

// FIFO for this one locked account generation. No external cursor or recipient.
func (l NoticeRelay) next(ctx context.Context, t devices.Ticket) (string, error) {
	s := l.Reader
	tx, err := s.DB.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return "", c.Unavailable
	}
	defer tx.Rollback()
	v, err := locked(ctx, tx, s, l.Authority, t)
	if err != nil {
		return "", err
	}
	k := v.Actor.Key()
	const q = `SELECT id FROM d1.outbox WHERE recipient=$1 AND generation=$2 AND status='queued'
 AND ((topic='notice.one' AND target=recipient) OR (topic='notice.all' AND target='system'))
 ORDER BY created,id LIMIT 1 FOR SHARE`
	var id string
	err = tx.QueryRowContext(ctx, q, k.ID, k.Generation).Scan(&id)
	if err != sql.ErrNoRows && (err != nil || !actionID.MatchString(id)) {
		return "", c.Unavailable
	}
	if ctx.Err() != nil || tx.Commit() != nil {
		return "", c.Unavailable
	}
	return id, nil
}

// Read back the committed reference in a NEW transaction. ProjectNotice is
// only reconstructing the payload digest for this exact staged tuple, never
// inserting another seen marker or authorizing a second delivery.
func (l NoticeRelay) reload(ctx context.Context, t devices.Ticket, z Stage) (d.Projection, string, error) {
	var none d.Projection
	s := l.Reader
	tx, err := s.DB.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return none, "", c.Unavailable
	}
	defer tx.Rollback()
	v, err := locked(ctx, tx, s, l.Authority, t)
	if err != nil {
		return none, "", err
	}
	k := v.Actor.Key()
	if k != z.Event.Recipient || z.Event.Environment != s.Environment {
		return none, "", c.Denied
	}
	prior, err := readStage(ctx, tx, s.Environment, z.Event.ID, k)
	if err != nil || prior != z {
		return none, "", c.Stale
	}
	var outcome string
	err = tx.QueryRowContext(ctx, `SELECT outcome FROM n1.final_notice WHERE environment=$1 AND id=$2 AND recipient=$3 AND generation=$4`, s.Environment, z.Event.ID, k.ID, k.Generation).Scan(&outcome)
	if err == nil {
		if (outcome != "delivered" && outcome != "failed") || ctx.Err() != nil || tx.Commit() != nil {
			return none, "", c.Unavailable
		}
		return none, outcome, nil
	}
	if err != sql.ErrNoRows {
		return none, "", c.Unavailable
	}
	item, ok, err := d.ProjectNotice(ctx, tx, s, v, z.Event.ID, make(map[string]bool))
	if err != nil || !ok || item.Event != z.Event || item.Notice.ID != z.Reference || item.PayloadSHA256 != z.Digest {
		return none, "", c.Stale
	}
	v.Actor.At = time.Now().UTC()
	if d.CheckRoom(ctx, tx, s, v) != nil || ctx.Err() != nil || tx.Commit() != nil {
		return none, "", c.Unavailable
	}
	return item, "", nil
}

// Confirm that the reader sees the SAME committed terminal decision as the
// settlement worker. Never report success from a transport or a stale replica.
func (l NoticeRelay) confirmed(ctx context.Context, z Stage, outcome string) (string, error) {
	s := l.Reader
	tx, err := s.DB.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return "", c.Unavailable
	}
	defer tx.Rollback()
	e := z.Event
	var ok bool
	const q = `SELECT q.status=$5 AND q.revision=$6 AND q.topic=$7 AND q.target=$8 AND q.created=$9
 FROM d1.outbox q JOIN d1.control p ON p.singleton AND p.environment=$1
 WHERE q.id=$2 AND q.recipient=$3 AND q.generation=$4`
	if tx.QueryRowContext(ctx, q, s.Environment, e.ID, e.Recipient.ID, e.Recipient.Generation, outcome, e.Revision, e.Topic, e.Target, e.Created).Scan(&ok) != nil || !ok {
		return "", c.Unavailable
	}
	stored, err := readStage(ctx, tx, s.Environment, e.ID, e.Recipient)
	if err != nil || stored != z {
		return "", c.Stale
	}
	f, sig, err := loadFinal(ctx, tx, z)
	if err != nil || f.Outcome != outcome || !validFinal(l.Pins, z, f, sig) || ctx.Err() != nil || tx.Commit() != nil {
		return "", c.Unavailable
	}
	return f.Outcome, nil
}

// One item per invocation. An empty string with nil error is an empty queue.
// Any error leaves the result unknown; never convert it into a terminal status.
func (l NoticeRelay) DeliverOne(ctx context.Context, t devices.Ticket) (string, error) {
	if ctx.Err() != nil || !l.ready() || r.CheckDB(ctx, l.Settlement, true) != nil {
		return "", c.Unavailable
	}
	id, err := l.next(ctx, t)
	if err != nil || id == "" {
		return "", err
	}
	z, _, err := StageNotice(ctx, l.Reader, l.Authority, t, id)
	if err != nil {
		return "", err
	}
	projection, prior, err := l.reload(ctx, t, z)
	if err != nil {
		return "", err
	}
	if prior != "" {
		if RetryNotice(ctx, l.Settlement, l.Pins, id, z.Event.Recipient) != nil {
			return "", c.Unavailable
		}
		return l.confirmed(ctx, z, prior)
	}
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	sub, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	f, sig, err := l.Receiver.ResolveNotice(sub, t, z, projection)
	if err != nil || sub.Err() != nil || f.Event != z.Event || f.PayloadSHA256 != z.Digest {
		return "", c.Unavailable
	}
	if AcceptNotice(ctx, l.Settlement, l.Pins, f, sig) != nil {
		return "", c.Unavailable
	}
	return l.confirmed(ctx, z, f.Outcome)
}
