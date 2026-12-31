package m4flow

import (
	"bytes"
	"context"
	"database/sql"
	"maps"
	"reflect"
	"slices"
	"time"

	"ultratel.local/chat/internal/calls"
	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/rtc"
)

// Stage only canonical effects. Keep grants and session values private.
func (r *NativeRows) writeDecision(ctx context.Context, tx *sql.Tx, cmd c.Command, subject string, proof []byte, s Snapshot, d Delta, current func() bool) (string, error) {
	if !r.ready(ctx) || !current() || len(proof) != 32 {
		return "", c.Denied
	}
	if err := r.save(ctx, tx, s, d); err != nil {
		return "", err
	}
	if !current() || !r.ready(ctx) {
		return "", c.Stale
	}
	event := nativeID()
	revision := max(uint64(1), d.Sequence)
	if x, ok := d.Calls[subject]; ok && (d.control == nil || cmd.Kind == LostCall) {
		revision = x.Revision
	}
	var seat, epoch uint64
	if d.control == nil || cmd.Kind == LostCall {
		l := s.Active[subject].Legs[cmd.Actor]
		seat, epoch = l.Link.Seat, l.Epoch
	}
	if event == "" || !nativeOnce(tx.ExecContext(ctx, `INSERT INTO m4.call_event
 (event,proof,subject,revision,decided,seat,epoch,result_digest) VALUES($1,$2,$3,$4,$5,$6,$7,$8)`,
		event, proof, subject, revision, s.Actor.At, seat, epoch, nativeResultDigest(d))) {
		return "", c.Unavailable
	}
	for i, n := range d.Notices {
		var id, generation any
		if n.To.Valid() {
			id, generation = n.To.ID, n.To.Generation
		} else if n.Kind != "room.invited" {
			return "", c.Invalid
		}
		// Keep the old seat and binding even after removal.
		var seat, through uint64
		var binding any
		switch n.Kind {
		case "rtc.revoked", "room.removed", "room.requestMic":
			leg := s.Active[n.Call].Legs[n.To]
			if leg.Link.Who != n.To || leg.Link.Call != n.Call || leg.Link.Room != n.Room || leg.Link.Seat == 0 {
				return "", c.Stale
			}
			seat = leg.Link.Seat
			binding = nativeDigest("barrier", leg.Link)
			if n.Kind == "rtc.revoked" {
				if !slices.Contains(d.Drop, rtc.Fence{Binding: leg.Link, Through: leg.Epoch}) {
					return "", c.Stale
				}
				through = leg.Epoch
			}
		}
		if !nativeOnce(tx.ExecContext(ctx, `INSERT INTO m4.call_outbox
 (event,ordinal,kind,call_id,room,recipient,generation,revision,seat,revoked_through,binding)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
			event, i, n.Kind, n.Call, n.Room, id, generation, n.Revision, seat, through, binding)) {
			return "", c.Unavailable
		}
	}
	if !nativeOnce(tx.ExecContext(ctx, `UPDATE m4.call_request SET event=$2
 WHERE proof=$1 AND event IS NULL AND expires>clock_timestamp()`, proof, event)) || !current() || !r.ready(ctx) {
		return "", c.Stale
	}
	return event, nil
}

// Re-run eligibility on the original invitations, leases and occupied seats.
// A successful answer has already replaced those deadlines in the new state.
func eligibleAt(ctx context.Context, q *nativeRequest, s Snapshot, want Delta, at, start time.Time) bool {
	if at.Before(s.Actor.At) {
		return false
	}
	s.Actor.At = at.UTC().Add(time.Since(start))
	if !s.Actor.At.Before(q.expires) || q.authorize(&s) != nil {
		return false
	}
	fresh, err := replayNative(s, q.in)
	if err != nil || !sameImpact(fresh, want) {
		return false
	}
	if g := want.Grant; g != nil {
		x := s.Active[q.in.Call]
		if !s.Ready || !valid(s, x) || !time.Now().Before(g.Until) || g.Validate(s.Actor, x.Authority(s.Actor, s.room(x.Room), s.Directory), s.Capabilities) != nil {
			return false
		}
	}
	return ctx.Err() == nil && q.live()
}

// Compare per stream across replays and exactly within the staged order.
func (r *NativeRows) beforeCommit(ctx context.Context, tx *sql.Tx, cmd c.Command, d Delta, event string, staged nativeStage, next writerMark, observed *rtc.Observation) bool {
	s, want := staged.prior, staged.result
	ordinary := d.request
	if !r.ready(ctx) || tx == nil || event == "" || next.sequence != want.Sequence || want.control != d.control {
		return false
	}
	var proof, owner []byte
	var expires time.Time
	var in Input
	subject := cmd.Resource
	if q := d.control; q != nil {
		if q.rows != r || q.op.Command != cmd || !q.used.Load() || !q.check(ctx, tx, false) || !reflect.DeepEqual(d, want) || !reflect.DeepEqual(q.ledger.active, s.Active) || !reflect.DeepEqual(q.ledger.entries, s.Entries) {
			return false
		}
		proof, owner, expires = q.proof, q.owner(), q.permit.Grant.Until
	} else {
		q := d.request
		d.request = nil
		if !r.admitted(q, cmd) || q.check(ctx, tx, false) != nil || (cmd.Kind == "issueCallGrant") != (want.Grant != nil) || !sameDecision(want, d) || !reflect.DeepEqual(s, q.original) {
			return false
		}
		in, proof, owner, expires = q.in, q.proof, nativeDigest("owner", q.ticket), q.expires
		if q.fresh != "" {
			subject = q.fresh
		}
	}
	if !r.confirm(ctx, tx, event, s, want, in) {
		return false
	}
	if q := want.control; q != nil {
		fresh, err := r.supervisor.Lock(ctx, tx, q.op, detachedSnapshot(s))
		if err != nil {
			return false
		}
		want.control = nil
		if !q.matches(fresh, want) {
			return false
		}
		replay, err := q.replay(detachedSnapshot(fresh))
		if err != nil || !reflect.DeepEqual(replay, want) || !q.check(ctx, tx, false) {
			return false
		}
		want.control = q
	} else {
		q := ordinary
		fresh, err := r.project(ctx, tx, q.ticket, in, Snapshot{Active: s.Active, Entries: s.Entries, Sequence: s.Sequence})
		if err != nil || fresh.Actor.At.Before(s.Actor.At) || q.authorize(&fresh) != nil {
			return false
		}
		fresh.FreshID = q.fresh
		at := fresh.Actor.At
		fresh.Actor.At = s.Actor.At
		if !reflect.DeepEqual(fresh, s) || q.check(ctx, tx, false) != nil {
			return false
		}
		s.Actor.At = at
	}
	var at time.Time
	revision := max(uint64(1), want.Sequence)
	var seat, epoch uint64
	if want.control == nil || cmd.Kind == LostCall {
		if x, found := want.Calls[subject]; found {
			revision = x.Revision
		}
		leg := staged.prior.Active[subject].Legs[cmd.Actor]
		seat, epoch = leg.Link.Seat, leg.Epoch
	}
	start := time.Now()
	if tx.QueryRowContext(ctx, `SELECT clock_timestamp() FROM m4.call_request q
 JOIN m4.call_event e ON q.event=e.event AND e.proof=q.proof
 JOIN m4.operations o ON o.event_id=e.event
 JOIN m4.writer w ON w.singleton AND w.sequence=o.sequence
 WHERE q.proof=$1 AND q.event=$2 AND q.command_digest=$3 AND q.expires>clock_timestamp()
 AND (o.actor,o.generation,o.operation_id,o.kind,o.resource,o.binding)=($4,$5,$6,$7,$8,$9)
 AND o.sequence=$10 AND q.owner_digest=$11 AND e.decided<=clock_timestamp()
 AND q.expires=$12 AND e.result_digest=$13 AND e.subject=$14 AND e.decided=$15 AND e.revision=$16
 AND e.seat=$17 AND e.epoch=$18 AND w.revision=$19 AND (NOT $20 OR q.control IS NULL)
 FOR SHARE OF q,e,o,w`, proof, event, nativeDigest("command", cmd), cmd.Actor.ID, cmd.Actor.Generation, cmd.ID, cmd.Kind, cmd.Resource, cmd.ContentBinding,
		next.sequence, owner, expires, nativeResultDigest(want), subject, staged.prior.Actor.At, revision, seat, epoch, next.revision, want.control != nil).Scan(&at) != nil || at.Before(s.Actor.At) || !r.ready(ctx) {
		return false
	}
	if q := want.control; q != nil {
		if observed != nil || !q.live() {
			return false
		}
		s.Actor.At = at.UTC().Add(time.Since(start))
		x := s.Active[subject]
		return s.Actor.At.Before(expires) && (cmd.Kind != LostCall || x.Own(s.Actor) && valid(s, x))
	}
	if !r.admitted(ordinary, cmd) || !eligibleAt(ctx, ordinary, s, want, at, start) {
		return false
	}
	transport := cmd.Kind == "reportMedia" || cmd.Kind == "signalCall" && ordinary.in.Action == "connected"
	if !transport {
		return observed == nil
	}
	if observed == nil || !s.Ready || !s.LegProof {
		return false
	}
	// Sample validates the original installed grant, not a synthetic replay
	// lease. This pure operation does not acquire the RT mutex. Only a real
	// report carries metrics. No sample from this recheck is published.
	s.Actor.At = at.UTC().Add(time.Since(start))
	if now := time.Now().UTC(); now.After(s.Actor.At) {
		s.Actor.At = now
	}
	x, ok := s.Active[ordinary.in.Call]
	if !ok || !x.Own(s.Actor) || !valid(s, x) || !s.Actor.At.Before(ordinary.expires) {
		return false
	}
	metrics := rtc.Metrics{}
	if cmd.Kind == "reportMedia" {
		metrics = ordinary.in.Metrics
	}
	_, err := observed.Sample(s.Actor, x.Authority(s.Actor, s.room(x.Room), s.Directory), s.Capabilities, metrics)
	return err == nil && ctx.Err() == nil && ordinary.live()
}

func (r *NativeRows) confirm(ctx context.Context, tx *sql.Tx, event string, s Snapshot, d Delta, in Input) bool {
	rows, err := tx.QueryContext(ctx, `SELECT n.ordinal,n.kind,n.call_id,n.room,COALESCE(n.recipient,''),COALESCE(n.generation,0),n.revision,n.seat,n.revoked_through,n.binding,
 (n.kind='room.invited')=(n.recipient IS NULL) AND (n.recipient IS NULL)=(n.generation IS NULL)
 AND (n.kind<>'rtc.revoked' OR EXISTS(SELECT FROM m4.call_barrier b WHERE b.binding=n.binding AND b.through_epoch=n.revoked_through))
 AND (n.kind<>'call.historyRemoved' OR EXISTS(SELECT FROM m4.call_erasure t WHERE
 (t.id,t.room,t.sequence,t.viewer,t.generation)=(n.call_id,n.room,n.revision,n.recipient,n.generation)))
 FROM m4.call_outbox n WHERE n.event=$1 ORDER BY n.sequence FOR SHARE OF n`, event)
	if err != nil {
		return false
	}
	defer rows.Close()
	seen := 0
	var fences []rtc.Fence
	var tombs []calls.Erasure
	for rows.Next() {
		var n Notice
		var ordinal int
		var observed, through uint64
		var binding []byte
		var ok bool
		if seen >= len(d.Notices) || rows.Scan(&ordinal, &n.Kind, &n.Call, &n.Room, &n.To.ID, &n.To.Generation, &n.Revision, &observed, &through, &binding, &ok) != nil || !ok || ordinal != seen || n != d.Notices[seen] {
			return false
		}
		switch n.Kind {
		case "rtc.revoked", "room.removed", "room.requestMic":
			old := s.Active[n.Call].Legs[n.To]
			if observed != old.Link.Seat || !bytes.Equal(binding, nativeDigest("barrier", old.Link)) {
				return false
			}
			if n.Kind == "rtc.revoked" {
				if through != old.Epoch {
					return false
				}
				fences = append(fences, rtc.Fence{Binding: old.Link, Through: through})
			} else if through != 0 {
				return false
			}
		default:
			if observed != 0 || through != 0 || binding != nil {
				return false
			}
			if n.Kind == "call.historyRemoved" {
				tombs = append(tombs, calls.Erasure{Call: n.Call, Room: n.Room, Seq: n.Revision, Viewer: n.To})
			}
		}
		seen++
	}
	if rows.Err() != nil || rows.Close() != nil || seen != len(d.Notices) || !sameItems(fences, d.Drop) || !sameItems(tombs, d.Tombs) {
		return false
	}
	all := d.control != nil
	state, err := r.indices(ctx, tx, in, all, true)
	if err != nil {
		return false
	}
	state.Actor.At = s.Actor.At
	active, entries := maps.Clone(s.Active), maps.Clone(s.Entries)
	for id, x := range d.Calls {
		if x.Live() {
			active[id] = x
		} else {
			delete(active, id)
		}
	}
	maps.Copy(entries, d.Entries)
	return reflect.DeepEqual(active, state.Active) && reflect.DeepEqual(entries, state.Entries) && controlSeats(ctx, tx, state, all)
}
