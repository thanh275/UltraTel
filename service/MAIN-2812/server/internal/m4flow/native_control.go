package m4flow

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"math"
	"reflect"
	"sync/atomic"
	"time"

	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/restart"
	"ultratel.local/chat/internal/rtc"
)

// Lock reconstructs D1 and device authority from the supplied primary.
type NativeSupervisor struct {
	Hold    HoldCallControl
	Lock    func(context.Context, *sql.Tx, CallControl, Snapshot) (Snapshot, error)
	Current func() bool
}
type controlCaller struct {
	ctx  context.Context
	rows *NativeRows
}
type nativeControl struct {
	ctx         context.Context
	rows        *NativeRows
	ledger      *Ledger
	op          CallControl
	permit      CallControlPermit
	proof       []byte
	ownerDigest [32]byte
	used        atomic.Bool
}

// Control is handed only to the authenticated, in-process supervisor.
// A source timestamp must use the primary clock, UTC microseconds. For a
// sweep Resource is the deployment, for retirement the old account ID,
// for loss the call ID. ContentBinding must be CallControlBinding of the
// original authenticated event. No user or caller supplied digest suffices.
func (r *NativeRows) Control(ctx context.Context, cmd c.Command, at time.Time, plan *restart.Plan, lost *rtc.Binding) error {
	plan, lost = freezeCallControl(plan, lost)
	if nilNoticeContext(ctx) || !r.alive(ctx) || ctx.Done() == nil {
		return c.Unavailable
	}
	l := r.ledger.Load()
	if l == nil {
		return c.Unavailable
	}
	s := Snapshot{Actor: c.Actor{At: at}, maintenance: &controlCaller{ctx: ctx, rows: r}}
	return l.Control(s, cmd, at, plan, lost)
}

func (l *Ledger) nativeSource() (*sqlCalls, *NativeRows) {
	source := l.source
	if p, ok := source.(*protectedAuthority); ok && p != nil {
		source = p.Authority
	}
	a, ok := source.(*sqlCalls)
	if !ok || a == nil {
		return nil, nil
	}
	r, _ := a.rows.(*NativeRows)
	return a, r
}

func (l *Ledger) command(env string, cmd c.Command, at time.Time, plan *restart.Plan, lost *rtc.Binding) (CallControl, error) {
	var zero CallControl
	if len(cmd.ContentBinding) != 64 {
		return zero, c.Invalid
	}
	binding, err := hex.DecodeString(cmd.ContentBinding)
	if err != nil || len(binding) != 32 || hex.EncodeToString(binding) != cmd.ContentBinding || !cmd.Actor.Valid() || cmd.Actor.Generation > math.MaxInt64 ||
		!validNoticeID(cmd.Actor.ID) || !validNoticeID(cmd.Resource) ||
		!validNoticeID(cmd.ID) || !callIdentifier(cmd.ID) || !callIdentifier(cmd.Actor.ID) || !callIdentifier(cmd.Resource) || at.IsZero() || at != at.UTC().Truncate(time.Microsecond) ||
		plan != nil && lost != nil {
		return zero, c.Invalid
	}
	op := CallControl{Environment: env, Command: cmd, At: at}
	switch {
	case plan != nil:
		rec, old := plan.Receipt, plan.Old
		scope, next := rec.Original.Scope, plan.Registry.Owner
		if cmd.Kind != RetireCalls || cmd.Actor != old || cmd.Resource != old.ID || !scope.Valid() ||
			scope.Account != old.ID || scope.Generation != old.Generation || scope.PinEpoch == ^uint64(0) || plan.Registry.Owner.PinEpoch != scope.PinEpoch+1 || !validNoticeID(rec.Original.Operation) || !validNoticeID(scope.Device) ||
			!callIdentifier(rec.NewAccount) || !validNoticeID(rec.NewAccount) || rec.NewAccount == old.ID || next.ID != rec.NewAccount ||
			next.Generation != rec.NewGeneration || rec.NewGeneration == 0 || rec.NewGeneration != old.Generation+1 ||
			rec.CutoverSeq == 0 || plan.Ledger.Offset == 0 || plan.Ledger.Kind != "retire" || plan.Ledger.Through != rec.CutoverSeq ||
			plan.Ledger.Account != old.ID || plan.Ledger.Generation != old.Generation || plan.Rotation.Request != rec.Original ||
			plan.Rotation.New != plan.Registry.Scope(scope.Device) || !plan.Rotation.InvalidateOpen || !plan.Rotation.PromoteEraseOnly || !plan.Rotation.UnsetErase {
			return zero, c.Denied
		}
		op.Retirement, op.Offset = rec, plan.Ledger.Offset
	case lost != nil:
		b := *lost
		leg := l.active[b.Call].Legs[b.Who]
		if cmd.Kind != LostCall || cmd.Actor != b.Who || cmd.Resource != b.Call || leg.Link != b ||
			b.Device == "" || b.Session == "" || b.Seat == 0 || leg.Epoch < b.Seat || !leg.Lost.IsZero() {
			return zero, c.Denied
		}
		op.Lost, op.Epoch = b, leg.Epoch
	default:
		if cmd.Kind != SweepCalls || cmd.Resource != env {
			return zero, c.Denied
		}
	}
	return op, nil
}

func (q *nativeControl) live() bool {
	return q != nil && q.rows.ready(q.ctx) && q.rows.ledger.Load() == q.ledger && q.permit.Grant.Bound == q.op &&
		q.permit.Current != nil && q.permit.Current() && q.rows.ready(q.ctx) && q.rows.ledger.Load() == q.ledger && time.Now().Before(q.permit.Grant.Until)
}
func (q *nativeControl) owner() []byte { return q.ownerDigest[:] }

// Recheck the immutable event permit in each locked transaction.
func (q *nativeControl) check(ctx context.Context, tx *sql.Tx, unused bool) bool {
	if !q.live() || !q.rows.ready(ctx) || tx == nil || q.permit.Check == nil {
		return false
	}
	grant := q.permit.Grant
	owner, err := controlDigest("grant", grant)
	if err != nil || owner != q.ownerDigest || grant.Bound != q.op || CallControlBinding(grant.Nonce) != q.op.Command.ContentBinding ||
		!bytes.Equal(q.proof, nativeDigest("supervisor-proof", grant.Nonce)) ||
		q.permit.Check(ctx, tx, grant) != nil || !q.live() {
		return false
	}
	op := q.op
	rev, seq := op.WriterRevision, op.WriterSequence
	if !unused {
		rev++
		seq = op.ResultSequence
	}
	cmd := op.Command
	var ok bool
	const check = `SELECT current_setting('transaction_isolation')='serializable'
 AND clock_timestamp()>=$1 AND clock_timestamp()<$2
 AND EXISTS(SELECT FROM d1.control WHERE singleton AND environment=$8 AND revision=$9)
 AND EXISTS(SELECT FROM m4.writer WHERE singleton AND revision=$10 AND sequence=$11)
 AND (NOT $3::boolean OR (NOT EXISTS (SELECT FROM m4.operations
 WHERE actor=$4 AND generation=$5 AND operation_id=$6)
 AND NOT EXISTS(SELECT FROM m4.call_request WHERE proof=$7)))`
	return tx.QueryRowContext(ctx, check, op.At, grant.Until, unused, cmd.Actor.ID, cmd.Actor.Generation, cmd.ID, q.proof, op.Environment, op.PolicyRevision, rev, seq).Scan(&ok) == nil &&
		ok && q.rows.ready(ctx) && q.live()
}

func (q *nativeControl) matches(s Snapshot, d Delta) bool {
	if !q.live() || d.Sequence != q.op.ResultSequence || s.Sequence != q.op.WriterSequence {
		return false
	}
	snapshot, err := controlDigest("snapshot", s)
	if err != nil || snapshot != q.op.Snapshot {
		return false
	}
	effects, err := controlDigest("effects", d)
	return err == nil && effects == q.op.Effects && q.live()
}

// Maintenance needs every busy seat. Ordinary writes cover the locked calls.
func controlSeats(ctx context.Context, tx *sql.Tx, s Snapshot, all bool) bool {
	want := map[c.Key]string{}
	for id, x := range s.Active {
		if id != x.ID || x.Created.After(s.Actor.At) || x.Started.After(s.Actor.At) {
			return false
		}
		for k, leg := range x.Legs {
			if !k.Valid() || want[k] != "" || leg.Link.Who != k || leg.Link.Call != id || leg.Link.Room != x.Room ||
				leg.Link.Seat == 0 || leg.Link.Seat > leg.Epoch || leg.Epoch > x.Revision || leg.Lease.IsZero() || leg.Lost.After(s.Actor.At) ||
				!unfenced(ctx, tx, leg) {
				return false
			}
			want[k] = id
		}
	}
	ids := make([]string, 0, len(s.Active))
	if !all {
		for id := range s.Active {
			ids = append(ids, id)
		}
	}
	raw, err := json.Marshal(ids)
	if err != nil {
		return false
	}
	rows, err := tx.QueryContext(ctx, `SELECT actor,generation,call_id FROM m4.call_leg
 WHERE $1 OR call_id IN (SELECT jsonb_array_elements_text($2::jsonb)) ORDER BY actor,generation FOR SHARE`, all, string(raw))
	if err != nil {
		return false
	}
	defer rows.Close()
	for rows.Next() {
		var k c.Key
		var id string
		if rows.Scan(&k.ID, &k.Generation, &id) != nil || id == "" || want[k] != id {
			return false
		}
		delete(want, k)
	}
	return rows.Err() == nil && rows.Close() == nil && len(want) == 0 && ctx.Err() == nil
}

func (q *nativeControl) snapshot(ctx context.Context, tx *sql.Tx) (Snapshot, error) {
	var zero Snapshot
	r := q.rows
	if !r.ready(ctx) || q.rows.ledger.Load() != q.ledger || tx == nil {
		return zero, c.Denied
	}
	mark, err := lockWriter(ctx, tx)
	if err != nil {
		return zero, c.Unavailable
	}
	if mark.revision != q.op.WriterRevision || mark.sequence != q.op.WriterSequence {
		return zero, c.Stale
	}
	s, err := r.read(ctx, tx, Input{}, true)
	if err != nil {
		return zero, err
	}
	s.Sequence = mark.sequence
	s.Actor.At = q.op.At
	if !controlSeats(ctx, tx, s, true) {
		return zero, c.Stale
	}
	s, err = r.supervisor.Lock(ctx, tx, q.op, detachedSnapshot(s))
	if err != nil || !r.ready(ctx) || r.ledger.Load() != q.ledger || s.Actor.At != q.op.At ||
		s.proposal || s.transport != nil || s.maintenance != nil || s.LegProof || s.RingProof || s.FreshID != "" ||
		s.Sequence != q.ledger.seq || !reflect.DeepEqual(s.Active, q.ledger.active) || !reflect.DeepEqual(s.Entries, q.ledger.entries) ||
		s.Registry == nil || s.Directory.People == nil || s.Groups == nil || s.Chats == nil {
		return zero, c.Stale
	}
	if _, err = s.Cap.End(s.Actor.At); err != nil {
		return zero, c.Invalid
	}
	for _, x := range s.Active {
		if x.Group && s.Groups[x.Room].ID != x.Room || !x.Group && s.Chats[x.Room].ID != x.Room {
			return zero, c.Stale
		}
		for k := range x.Legs {
			if _, ok := s.Registry[k]; !ok || s.Directory.People[k].Key != k {
				return zero, c.Stale
			}
		}
		for k, i := range x.Invites {
			if s.Directory.People[k].Key != k || s.Directory.People[i.From].Key != i.From {
				return zero, c.Stale
			}
		}
	}
	if q.op.Command.Kind == LostCall {
		b := q.op.Lost
		x := s.Active[b.Call]
		l := x.Legs[b.Who]
		if s.Actor.Key() != b.Who || l.Link != b || l.Epoch != q.op.Epoch || !x.Own(s.Actor) || !valid(s, x) {
			return zero, c.Denied
		}
	}
	return detachedSnapshot(s), nil
}
func (q *nativeControl) replay(s Snapshot) (Delta, error) {
	d, err := q.compute(s)
	if err != nil {
		return Delta{}, err
	}
	if q.ledger.check(d) != nil || d.intent != nil || d.request != nil || d.Grant != nil || d.observed != nil || d.control != nil || d.grantDigest != ([32]byte{}) ||
		d.Sample != nil || d.Tracks != nil || orderControl(&d) != nil {
		return Delta{}, c.Stale
	}
	return detachedDelta(d), nil
}
func (q *nativeControl) compute(s Snapshot) (Delta, error) {
	switch q.op.Command.Kind {
	case SweepCalls:
		return Sweep(s, q.op.At, c.Key{})
	case RetireCalls:
		// Derive both owners from the authenticated A4 receipt.
		var p restart.Plan
		p.Old = q.op.Command.Actor
		p.Registry.Owner.ID = q.op.Retirement.NewAccount
		return Retire(s, p, q.op.At)
	case LostCall:
		return Lost(s, q.op.Lost)
	}
	return Delta{}, c.Invalid
}

// The supervisor holds the permit across both primary transactions and RT teardown.
func (l *Ledger) runControl(a *sqlCalls, r *NativeRows, caller *controlCaller, cmd c.Command, at time.Time, plan *restart.Plan, lost *rtc.Binding) error {
	if r.ledger.Load() != l || !r.loaded.Load() || !r.alive(r.life) {
		return c.Unavailable
	}
	parent := r.life
	if caller != nil {
		if caller.rows != r || !r.alive(caller.ctx) {
			return c.Denied
		}
		parent = caller.ctx
	}
	op, err := l.command(r.env, cmd, at, plan, lost)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	stop := context.AfterFunc(r.life, cancel)
	defer stop()
	tx, err := a.begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if tx.QueryRowContext(ctx, `SELECT revision FROM d1.control WHERE singleton AND environment=$1 FOR SHARE`, r.env).Scan(&op.PolicyRevision) != nil ||
		op.PolicyRevision == 0 || !r.alive(ctx) {
		return c.Unavailable
	}
	op.WriterRevision, op.WriterSequence = a.mark.revision, a.mark.sequence
	if op.WriterRevision >= math.MaxInt64 || !r.ready(ctx) {
		return c.Stale
	}
	q := &nativeControl{ctx: ctx, rows: r, ledger: l, op: op}
	s, err := q.snapshot(ctx, tx)
	if err != nil {
		return err
	}
	d, err := q.replay(s)
	if err != nil {
		return err
	}
	op.ResultSequence = d.Sequence
	if op.Snapshot, err = controlDigest("snapshot", s); err != nil {
		return err
	}
	if op.Effects, err = controlDigest("effects", d); err != nil {
		return err
	}
	if !r.ready(ctx) || !time.Now().Before(at.Add(5*time.Second)) {
		return c.Stale
	}

	p, err := r.supervisor.Hold(ctx, tx, op)
	if p.Release != nil {
		defer p.Release()
	}
	g := p.Grant
	if err != nil || p.Release == nil || p.Check == nil || p.Current == nil || g.Bound != op ||
		g.Nonce == ([32]byte{}) || CallControlBinding(g.Nonce) != cmd.ContentBinding ||
		g.Until != g.Until.UTC().Truncate(time.Microsecond) || !g.Until.After(at) || g.Until.After(at.Add(5*time.Second)) || !r.ready(ctx) {
		return c.Denied
	}
	bound, closeTurn := context.WithDeadline(ctx, g.Until)
	defer closeTurn()
	q.ctx, q.op, q.permit = bound, op, p
	q.proof = nativeDigest("supervisor-proof", g.Nonce)
	q.ownerDigest, err = controlDigest("grant", g)
	if err != nil || !q.check(bound, tx, true) || !q.matches(s, d) || tx.Commit() != nil || !q.live() {
		return c.Stale
	}
	d.control = q
	// Empty results also consume the authenticated operation exactly once.
	if _, err = l.commit(cmd, d); err != nil {
		return err
	}
	if !q.live() {
		return c.Unavailable
	}
	return nil
}

func (r *NativeRows) stageControl(ctx context.Context, tx *sql.Tx, cmd c.Command, d Delta, staged *nativeStage) (string, error) {
	q := d.control
	if q == nil || q.rows != r || q.op.Command != cmd || !maintenanceKind(cmd.Kind) ||
		!q.used.CompareAndSwap(false, true) || !q.check(ctx, tx, true) || d.Grant != nil {
		return "", c.Denied
	}
	d.control = nil
	s, err := q.snapshot(ctx, tx)
	if err != nil || !q.matches(s, d) {
		return "", c.Stale
	}
	want, err := q.replay(s)
	if err != nil || !reflect.DeepEqual(want, d) || !q.check(ctx, tx, true) || !q.matches(s, want) {
		return "", c.Stale
	}
	if !nativeOnce(tx.ExecContext(ctx, `INSERT INTO m4.call_request(proof,owner_digest,command_digest,expires)
 SELECT $1,$2,$3,$4 WHERE $4::timestamptz>clock_timestamp() ON CONFLICT DO NOTHING`, q.proof,
		q.owner(), nativeDigest("command", cmd), q.permit.Grant.Until)) || !q.live() {
		return "", c.Denied
	}
	want.control = q
	staged.prior, staged.result = s, want
	return r.writeDecision(ctx, tx, cmd, cmd.Resource, q.proof, s, want, q.live)
}
