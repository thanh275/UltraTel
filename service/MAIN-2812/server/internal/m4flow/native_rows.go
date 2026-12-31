package m4flow

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"database/sql"
	"encoding/gob"
	"encoding/json"
	"io"
	"reflect"
	"sync/atomic"
	"time"

	"ultratel.local/chat/internal/calls"
	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
	"ultratel.local/chat/internal/rtc"
)

// LockNative supplies D1, A3, G1, privacy and current RT capabilities under
// the caller's SQL locks. It must not reenter Ledger or contact the transport.
type LockNative func(context.Context, *sql.Tx, devices.Ticket, Input, Snapshot) (Snapshot, error)

type NativeRows struct {
	life       context.Context
	db         *sql.DB
	env        string
	box        cipher.AEAD
	lock       LockNative
	requests   nativeRequests
	loaded     atomic.Bool
	supervisor NativeSupervisor
	ledger     atomic.Pointer[Ledger]
}

var _ CallRows = (*NativeRows)(nil)

// life belongs to the sole writer. The supervisor must fence all previous
// transports before startup and cancel life on loss of that exclusive lease.
// key is a private, stable, deployment-specific data encryption key.
func NewNativeRows(life context.Context, db *sql.DB, env string, key []byte, lock LockNative, supervisor NativeSupervisor) (*NativeRows, error) {
	if nilNoticeContext(life) || life.Done() == nil || life.Err() != nil || db == nil || !callIdentifier(env) || lock == nil || supervisor.Hold == nil || supervisor.Lock == nil || supervisor.Current == nil || !supervisor.Current() || len(key) != 32 || bytes.Equal(key, make([]byte, 32)) {
		return nil, c.Unavailable
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, c.Unavailable
	}
	box, err := cipher.NewGCM(block)
	if err != nil {
		return nil, c.Unavailable
	}
	return &NativeRows{life: life, db: db, env: env, box: box, lock: lock, supervisor: supervisor}, nil
}

func (r *NativeRows) alive(ctx context.Context) bool {
	return r != nil && r.life != nil && r.supervisor.Current != nil && !nilNoticeContext(ctx) && r.life.Err() == nil && ctx.Err() == nil && r.supervisor.Current() && r.life.Err() == nil && ctx.Err() == nil
}

func (r *NativeRows) ready(ctx context.Context) bool {
	if !r.alive(ctx) || !r.loaded.Load() {
		return false
	}
	l := r.ledger.Load()
	return l != nil && l.attachment != nil && l.attachment.Err() == nil && r.ledger.Load() == l
}

// Authenticate type, ID, deployment and revision before decoding.
const maxCallRow = 4 << 20

func (r *NativeRows) aad(kind, id string, v uint64) []byte {
	b, _ := json.Marshal([]any{"m4/v1", r.env, kind, id, v})
	return b
}
func (r *NativeRows) seal(kind, id string, v uint64, value any) ([]byte, error) {
	var b bytes.Buffer
	if gob.NewEncoder(&b).Encode(value) != nil || b.Len()+r.box.NonceSize()+r.box.Overhead() > maxCallRow {
		return nil, c.Invalid
	}
	defer clear(b.Bytes())
	nonce := make([]byte, r.box.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, c.Unavailable
	}
	return r.box.Seal(nonce, nonce, b.Bytes(), r.aad(kind, id, v)), nil
}
func (r *NativeRows) open(kind, id string, v uint64, data []byte, value any) error {
	if !callIdentifier(id) || v == 0 || len(data) > maxCallRow || len(data) < r.box.NonceSize()+r.box.Overhead() {
		return c.Invalid
	}
	n := r.box.NonceSize()
	b, err := r.box.Open(nil, data[:n], data[n:], r.aad(kind, id, v))
	if err != nil {
		return c.Unavailable
	}
	defer clear(b)
	d := gob.NewDecoder(bytes.NewReader(b))
	if d.Decode(value) != nil || d.Decode(nil) != io.EOF {
		return c.Invalid
	}
	return nil
}

// The writer lock also covers empty call and busy-seat ranges.
func (r *NativeRows) read(ctx context.Context, tx *sql.Tx, in Input, all bool) (Snapshot, error) {
	return r.indices(ctx, tx, in, all, false)
}

// On ordinary writes only a target or replaced call can enter history.
func (r *NativeRows) indices(ctx context.Context, tx *sql.Tx, in Input, all, post bool) (Snapshot, error) {
	var s Snapshot
	if !r.alive(ctx) || tx == nil {
		return s, c.Unavailable
	}
	s.Active = make(map[string]calls.Call)
	s.Entries = make(map[string]calls.Entry)
	rows, err := tx.QueryContext(ctx, `SELECT id,revision,data FROM m4.call_state
 WHERE $1::boolean OR id=$2 OR id=$3 OR id IN
 (SELECT call_id FROM m4.call_leg WHERE actor=$4 AND generation=$5)
 ORDER BY id FOR SHARE`, all, in.Call, in.Replace, in.Cmd.Actor.ID, in.Cmd.Actor.Generation)
	if err != nil {
		return s, c.Unavailable
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var v uint64
		var b []byte
		var x calls.Call
		if rows.Scan(&id, &v, &b) != nil || r.open("call", id, v, b, &x) != nil || x.ID != id || x.Revision != v || !x.Live() || len(x.Legs) == 0 || len(x.Legs) > 20 {
			return Snapshot{}, c.Stale
		}
		s.Active[id] = x
	}
	if rows.Err() != nil || rows.Close() != nil {
		return Snapshot{}, c.Unavailable
	}
	history := all || in.Cmd.Kind == "callHistory" || in.Cmd.Kind == "deleteCallHistory"
	if !history && !post {
		return s, nil
	}
	rows, err = tx.QueryContext(ctx, `SELECT id,sequence,data FROM m4.call_history WHERE $1 OR id=$2 OR id=$3 ORDER BY sequence FOR SHARE`, history, in.Call, in.Replace)
	if err != nil {
		return Snapshot{}, c.Unavailable
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var v uint64
		var b []byte
		var x calls.Entry
		if rows.Scan(&id, &v, &b) != nil || r.open("history", id, v, b, &x) != nil || x.ID != id || x.Seq != v {
			return Snapshot{}, c.Stale
		}
		s.Entries[id] = x
	}
	if rows.Err() != nil || rows.Close() != nil {
		return Snapshot{}, c.Unavailable
	}
	return s, nil
}

func (r *NativeRows) snapshot(ctx context.Context, tx *sql.Tx, t devices.Ticket, in Input, writer bool) (Snapshot, error) {
	var zero Snapshot
	if !r.ready(ctx) || tx == nil || !t.Scope.Valid() || t.Session == "" || t.Epoch == 0 || in.Cmd.Actor != (c.Actor{Ticket: t}).Key() {
		return zero, c.Denied
	}
	s, err := r.read(ctx, tx, in, false)
	if err != nil {
		return zero, err
	}
	if writer {
		mark, err := lockWriter(ctx, tx)
		if err != nil {
			return zero, c.Unavailable
		}
		s.Sequence = mark.sequence
	}
	return r.checkedLock(ctx, tx, t, in, s)
}
func (r *NativeRows) checkedLock(ctx context.Context, tx *sql.Tx, t devices.Ticket, in Input, prior Snapshot) (Snapshot, error) {
	var zero Snapshot
	for _, x := range prior.Active {
		for _, leg := range x.Legs {
			if !unfenced(ctx, tx, leg) {
				return zero, c.Stale
			}
		}
	}
	return r.project(ctx, tx, t, in, prior)
}

// Recheck authority on old seats. Verify the new barriers separately.
func (r *NativeRows) project(ctx context.Context, tx *sql.Tx, t devices.Ticket, in Input, prior Snapshot) (Snapshot, error) {
	var zero Snapshot
	s, err := r.lock(ctx, tx, t, copyCallInput(in), detachedSnapshot(prior))
	if err != nil {
		return zero, err
	}
	if s.Sequence != prior.Sequence || !reflect.DeepEqual(prior.Active, s.Active) || !reflect.DeepEqual(prior.Entries, s.Entries) ||
		s.proposal || s.transport != nil || s.maintenance != nil {
		return zero, c.Stale
	}
	if !r.ready(ctx) || s.Actor.Ticket != t || s.Actor.At.IsZero() || !s.Actor.Registry.Current(t) || !s.Directory.Live(in.Cmd.Actor) {
		return zero, c.Denied
	}
	s.LegProof, s.RingProof = false, false
	return detachedSnapshot(s), nil
}

// Delete changed seats together before inserting replacements.
func (r *NativeRows) save(ctx context.Context, tx *sql.Tx, prior Snapshot, d Delta) error {
	for _, f := range d.Drop {
		if err := barrier(ctx, tx, f); err != nil {
			return err
		}
	}
	for id := range d.Calls {
		result, err := tx.ExecContext(ctx, `DELETE FROM m4.call_leg WHERE call_id=$1`, id)
		if err != nil {
			return c.Unavailable
		}
		n, err := result.RowsAffected()
		if err != nil || n != int64(len(prior.Active[id].Legs)) {
			return c.Stale
		}
	}
	for id, x := range d.Calls {
		v := prior.Active[id].Revision
		if x.ID != id || x.Revision <= v {
			return c.Stale
		}
		if !x.Live() {
			if !nativeOnce(tx.ExecContext(ctx, `DELETE FROM m4.call_state WHERE id=$1 AND revision=$2`, id, v)) {
				return c.Stale
			}
			continue
		}
		data, err := r.seal("call", id, x.Revision, x)
		if err != nil {
			return err
		}
		if v == 0 {
			if !nativeOnce(tx.ExecContext(ctx, `INSERT INTO m4.call_state(id,revision,data)
 SELECT $1,$2,$3 WHERE NOT EXISTS(SELECT FROM m4.call_history WHERE id=$1)`, id, x.Revision, data)) {
				return c.Stale
			}
		} else if !nativeOnce(tx.ExecContext(ctx, `UPDATE m4.call_state SET revision=$2,data=$3 WHERE id=$1 AND revision=$4`, id, x.Revision, data, v)) {
			return c.Stale
		}
		for k, l := range x.Legs {
			if !unfenced(ctx, tx, l) || !nativeOnce(tx.ExecContext(ctx, `INSERT INTO m4.call_leg(actor,generation,call_id) VALUES($1,$2,$3)`, k.ID, k.Generation, id)) {
				return c.Stale
			}
		}
	}
	for id, x := range d.Entries {
		data, err := r.seal("history", id, x.Seq, x)
		if err != nil {
			return err
		}
		if prior.Entries[id].ID != "" {
			if !nativeOnce(tx.ExecContext(ctx, `UPDATE m4.call_history SET data=$3 WHERE id=$1 AND sequence=$2`, id, x.Seq, data)) {
				return c.Stale
			}
		} else if !nativeOnce(tx.ExecContext(ctx, `INSERT INTO m4.call_history(id,sequence,data) VALUES($1,$2,$3)`, id, x.Seq, data)) {
			return c.Stale
		}
	}
	for _, t := range d.Tombs {
		if !nativeOnce(tx.ExecContext(ctx, `INSERT INTO m4.call_erasure(id,room,sequence,viewer,generation) VALUES($1,$2,$3,$4,$5)`, t.Call, t.Room, t.Seq, t.Viewer.ID, t.Viewer.Generation)) {
			return c.Stale
		}
	}
	return nil
}

func (r *NativeRows) Load(ctx context.Context, tx *sql.Tx) (map[string]calls.Call, map[string]calls.Entry, error) {
	if !r.alive(ctx) || tx == nil || !r.loaded.CompareAndSwap(false, true) {
		return nil, nil, c.Unavailable
	}
	s, err := r.read(ctx, tx, Input{}, true)
	if err != nil {
		return nil, nil, err
	}
	d := newDelta(0)
	for id, x := range s.Active {
		x = x.Copy()
		if x.Advance(x.Revision) != nil {
			return nil, nil, c.Stale
		}
		for k, l := range x.Legs {
			d.Drop = append(d.Drop, rtc.Fence{Binding: l.Link, Through: l.Epoch})
			l.Epoch = x.Revision
			l.Mic, l.Camera, l.Connected = false, false, false
			x.Legs[k] = l
		}
		d.Calls[id] = x
	}
	if err = r.save(ctx, tx, s, d); err != nil || !r.alive(ctx) {
		return nil, nil, c.Unavailable
	}
	return d.Calls, s.Entries, nil
}

func (r *NativeRows) Resolve(ctx context.Context, tx *sql.Tx, t devices.Ticket, cmd c.Command) (Snapshot, error) {
	var zero Snapshot
	if !r.ready(ctx) || tx == nil {
		return zero, c.Unavailable
	}
	if maintenanceKind(cmd.Kind) {
		return zero, c.Denied
	}
	q := r.requests.lookup(t, cmd)
	if !q.live() {
		if cmd.Kind != "issueCallGrant" {
			return zero, c.Denied
		}
		s, err := r.snapshot(ctx, tx, t, Input{Cmd: cmd, Call: cmd.Resource}, true)
		x := s.Active[cmd.Resource]
		if err != nil || !x.Own(s.Actor) || !valid(s, x) || !committedIssue(ctx, tx, t, cmd, x) {
			return zero, c.Denied
		}
		s.LegProof = true
		return s, nil
	}
	if q.check(ctx, tx, false) != nil {
		return zero, c.Denied
	}
	in := q.in
	derived := cmd != in.Cmd
	if derived {
		if cmd.Kind != "getCall" || cmd.ID != "" || cmd.Actor != in.Cmd.Actor {
			return zero, c.Denied
		}
		in = Input{Cmd: cmd, Call: cmd.Resource}
	}
	s, err := r.snapshot(ctx, tx, t, in, true)
	if err != nil {
		return zero, err
	}
	if derived {
		if s.Actor.Authorize() != nil {
			return zero, c.Denied
		}
		return s, nil
	}
	if q.authorize(&s) != nil {
		return zero, c.Denied
	}
	s.FreshID = q.fresh
	if cmd.ID != "" && q.original.Actor.At.IsZero() {
		q.original = detachedSnapshot(s)
	}
	return s, nil
}

// LockLeg reconstitutes a live binding internally. Only the private room
// delivery adapter and transport resolver may call it. Device epoch follows
// local relock while the login, PIN epoch and occupied seat must still match.
func (r *NativeRows) LockLeg(ctx context.Context, tx *sql.Tx, k c.Key, device, room, id string) (c.Actor, rtc.Authority, rtc.Capabilities, error) {
	denied := func() (c.Actor, rtc.Authority, rtc.Capabilities, error) {
		return c.Actor{}, rtc.Authority{}, rtc.Capabilities{}, c.Denied
	}
	if !r.ready(ctx) || tx == nil || !k.Valid() || !callIdentifier(id) || !callIdentifier(room) || !callIdentifier(device) {
		return denied()
	}
	in := Input{Cmd: c.Command{Actor: k, Kind: "nativeTransport", Resource: id}, Call: id}
	s, err := r.read(ctx, tx, in, false)
	if err != nil {
		return denied()
	}
	x := s.Active[id]
	l := x.Legs[k]
	b := l.Link
	if x.Room != room || b.Room != room || b.Call != id || b.Who != k || b.Device != device || !unfenced(ctx, tx, l) {
		return denied()
	}
	var t devices.Ticket
	t.Scope.Account, t.Scope.Generation, t.Scope.PinEpoch, t.Scope.Device = k.ID, k.Generation, b.Generation, device
	t.Session = b.Session
	if tx.QueryRowContext(ctx, `SELECT device_epoch FROM authority.device
 WHERE environment=$1 AND account_id=$2 AND generation=$3 AND device_id=$4 AND pin_epoch=$5
 AND NOT remote_locked AND NOT revoked AND valid_until>clock_timestamp() FOR SHARE`, r.env, k.ID, k.Generation, device, b.Generation).Scan(&t.Epoch) != nil || t.Epoch == 0 {
		return denied()
	}
	s, err = r.checkedLock(ctx, tx, t, in, s)
	if err != nil || !s.Ready || s.Actor.Ticket != t || !r.ready(ctx) || !valid(s, x) {
		return denied()
	}
	auth := x.Authority(s.Actor, s.room(room), s.Directory)
	if _, err := rtc.AuthorizeRoom(s.Actor, auth, s.Capabilities); err != nil {
		return denied()
	}
	return s.Actor, auth, s.Capabilities, nil
}

func (r *NativeRows) ResolveTransport(b rtc.Binding) (c.Actor, rtc.Authority, rtc.Capabilities, error) {
	var a c.Actor
	var auth rtc.Authority
	var caps rtc.Capabilities
	if r == nil || !r.ready(r.life) {
		return a, auth, caps, c.Unavailable
	}
	ctx, cancel := context.WithTimeout(r.life, 2*time.Second)
	defer cancel()
	tx, err := r.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return a, auth, caps, c.Unavailable
	}
	defer tx.Rollback()
	a, auth, caps, err = r.LockLeg(ctx, tx, b.Who, b.Device, b.Room, b.Call)
	if err != nil || auth.Binding != b || tx.Commit() != nil || !r.ready(ctx) || !time.Now().Before(auth.Until) {
		return c.Actor{}, rtc.Authority{}, rtc.Capabilities{}, c.Denied
	}
	return a, auth, caps, nil
}

func sameDecision(want, got Delta) bool {
	var grant [32]byte
	if want.Grant != nil {
		hash := nativeDigest("issued", *want.Grant)
		if len(hash) != len(grant) {
			return false
		}
		copy(grant[:], hash)
	}
	return got.observed == nil && got.Grant == nil && got.grantDigest == grant && got.control == nil && got.intent == nil && got.request == nil && sameEffects(want, got)
}
func nativeResultDigest(d Delta) []byte {
	if q := d.control; q != nil {
		return q.op.Effects[:]
	}
	return nativeDigest("result", struct {
		Tracks []c.Key
		Sample *rtc.Sample
	}{d.Tracks, d.Sample})
}
func (r *NativeRows) Stage(ctx context.Context, tx *sql.Tx, cmd c.Command, d Delta) (string, error) {
	return r.stage(ctx, tx, cmd, d, new(nativeStage))
}

type nativeStage struct {
	prior  Snapshot
	result Delta
}

func (r *NativeRows) stage(ctx context.Context, tx *sql.Tx, cmd c.Command, d Delta, staged *nativeStage) (string, error) {
	if !r.ready(ctx) || tx == nil || cmd.ID == "" {
		return "", c.Denied
	}
	if d.control != nil || maintenanceKind(cmd.Kind) {
		return r.stageControl(ctx, tx, cmd, d, staged)
	}
	q := d.request
	d.request = nil
	s, want, err := r.review(ctx, tx, q, cmd)
	if err != nil || !sameDecision(want, d) {
		return "", c.Stale
	}
	subject := cmd.Resource
	if q.fresh != "" {
		subject = q.fresh
	}
	staged.prior, staged.result = s, want
	return r.writeDecision(ctx, tx, cmd, subject, q.proof, s, want, q.live)
}

// IssueControl is private to the authenticated A3 supervisor. It must derive
// the ticket itself. Deliver the one-use reference only on that device's secure
// channel, after committing the transaction. Never put it in a notification.
func (r *NativeRows) IssueControl(ctx context.Context, tx *sql.Tx, t devices.Ticket, call, kind string) (string, error) {
	if !r.ready(ctx) || tx == nil || !callIdentifier(call) || kind != "leg" && kind != "ring" {
		return "", c.Denied
	}
	in := Input{Call: call, Cmd: c.Command{Actor: (c.Actor{Ticket: t}).Key(), Kind: "issueCallGrant", Resource: call}}
	if kind == "ring" {
		in.Cmd.Kind = "declineCall"
	}
	s, err := r.snapshot(ctx, tx, t, in, false)
	if err != nil {
		return "", err
	}
	x, a := s.Active[call], s.Actor
	k := a.Key()
	var seat, epoch uint64
	var until time.Time
	if kind == "leg" {
		if !x.Own(a) {
			return "", c.Denied
		}
		l := x.Legs[k]
		seat, epoch, until = l.Link.Seat, l.Epoch, l.Lease
	} else {
		if !valid(s, x) || !x.Invited(a, s.room(x.Room), s.Directory) {
			return "", c.Denied
		}
		epoch, until = x.Revision, x.Invites[k].Until
	}
	id := nativeID()
	if id == "" || !r.alive(ctx) || !nativeOnce(tx.ExecContext(ctx, `INSERT INTO m4.call_control
 (reference,owner_digest,call_id,kind,seat,epoch,expires)
 SELECT $1,$2,$3,$4,$5,$6,$7 WHERE $7::timestamptz>clock_timestamp()`,
		nativeDigest("control", id), nativeDigest("owner", t), call, kind, seat, epoch, until)) || !r.ready(ctx) || !time.Now().Before(until) {
		return "", c.Unavailable
	}
	return id, nil
}

// A detached proposal cannot observe transport or authorize a fence.
func (l *Ledger) approved(t devices.Ticket, cmd c.Command, s Snapshot, change func(Snapshot) (Delta, error)) (Delta, error) {
	var zero Delta
	a, r := l.nativeSource()
	var q *nativeRequest
	if r != nil {
		q = r.requests.lookup(t, cmd)
		if !r.admitted(q, cmd) || r.ledger.Load() != l || q.ticket != t || !reflect.DeepEqual(s, q.original) || !l.matchesCallState(s, q.in) {
			return zero, c.Stale
		}
	} else {
		l.populate(&s)
	}
	base := detachedSnapshot(s)
	view := detachedSnapshot(base)
	view.proposal = true
	offered, err := change(view)
	if err != nil {
		return zero, err
	}
	if offered.observed != nil || offered.control != nil || offered.request != nil || offered.grantDigest != ([32]byte{}) {
		return zero, c.Denied
	}
	var in Input
	if q != nil {
		if !r.admitted(q, cmd) || offered.intent != nil && !reflect.DeepEqual(*offered.intent, q.in) {
			return zero, c.Denied
		}
		in = copyCallInput(q.in)
	} else {
		if offered.intent == nil {
			return zero, c.Denied
		}
		in = copyCallInput(*offered.intent)
	}
	if !boundCallInput(in, cmd) {
		return zero, c.Denied
	}
	base.transport = &l.links
	expected, err := decide(base, in)
	if err != nil {
		return zero, err
	}
	if !reflect.DeepEqual(expected.Grant, offered.Grant) || !sameEffects(expected, offered) {
		return zero, c.Stale
	}
	if q == nil {
		return detachedDelta(expected), nil
	}

	// Recheck before teardown. Release the primary before taking RT locks.
	ctx, cancel := context.WithTimeout(q.ctx, 5*time.Second)
	defer cancel()
	tx, err := a.begin(ctx)
	if err != nil {
		return zero, err
	}
	defer tx.Rollback()
	prior, want, err := r.review(ctx, tx, q, cmd)
	if err != nil {
		return zero, err
	}
	if !reflect.DeepEqual(want.Grant, expected.Grant) || !sameEffects(want, expected) || q.check(ctx, tx, true) != nil {
		return zero, c.Stale
	}
	var at time.Time
	start := time.Now()
	if tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&at) != nil || tx.Commit() != nil || !r.admitted(q, cmd) ||
		!eligibleAt(ctx, q, prior, want, at, start) {
		return zero, c.Stale
	}
	want.observed = expected.observed
	want.request = q
	return detachedDelta(want), nil
}

func (r *NativeRows) admitted(q *nativeRequest, cmd c.Command) bool {
	return q.live() && q.in.Cmd == cmd && q == r.requests.lookup(devices.Ticket{}, cmd) && r.ready(q.ctx) && q.live()
}

func (r *NativeRows) review(ctx context.Context, tx *sql.Tx, q *nativeRequest, cmd c.Command) (Snapshot, Delta, error) {
	var empty Snapshot
	var zero Delta
	if !r.admitted(q, cmd) || q.original.Actor.At.IsZero() || q.check(ctx, tx, true) != nil {
		return empty, zero, c.Denied
	}
	s, err := r.snapshot(ctx, tx, q.ticket, q.in, true)
	if err != nil || q.authorize(&s) != nil || s.Actor.At.Before(q.original.Actor.At) {
		return empty, zero, c.Denied
	}
	s.FreshID = q.fresh
	fresh, err := replayNative(s, q.in)
	if err != nil {
		return empty, zero, err
	}
	s.Actor.At = q.original.Actor.At
	if !reflect.DeepEqual(s, q.original) {
		return empty, zero, c.Stale
	}
	want, err := replayNative(s, q.in)
	if err != nil || !sameImpact(fresh, want) || !r.admitted(q, cmd) {
		return empty, zero, c.Stale
	}
	return s, want, nil
}
