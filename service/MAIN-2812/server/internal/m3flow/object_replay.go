package m3flow

import (
	"context"
	"database/sql"
	"time"

	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/media"
	s "ultratel.local/chat/internal/storage"
)

// A receipt continuation is an immutable snapshot, not an authorization.
// Never persist the session secret. Its full ticket digest is part of AAD.
type objectCompletion struct {
	Receipt           c.Receipt
	Transfer          TransferRequest
	Publication       Publication
	Object            s.Object
	Reference, Permit string
	RoomVersion       uint64
	Deadline          time.Time
}

func (v *SQLObjects) recordObject(ctx context.Context, tx *sql.Tx, a c.Actor, done objectCompletion) error {
	r := done.Receipt
	if r.Command.Actor != a.Key() || r.EventID == "" || r.Subject == "" || r.Seq == 0 || r.Revision == 0 ||
		!r.At.Equal(a.At) || r.At.Nanosecond()%1000 != 0 {
		return c.Stale
	}
	return v.save(ctx, tx, a, "receipt", r.EventID, r.EventID, time.Time{}, done)
}

func (v *SQLObjects) completion(ctx context.Context, tx *sql.Tx, a c.Actor, event string) (objectCompletion, error) {
	var done, none objectCompletion
	if _, err := v.load(ctx, tx, a, "receipt", event, event, &done, false); err != nil {
		return none, err
	}
	r := done.Receipt
	cmd := r.Command
	if r.EventID != event || cmd.Actor != a.Key() || r.Subject == "" || r.Seq == 0 || r.Seq > roomLimit || r.Revision == 0 || r.Revision > roomLimit ||
		r.At.IsZero() || r.At.After(a.At) || done.RoomVersion == 0 || done.Object.Zone != v.reads.Zone {
		return none, c.Stale
	}
	var found string
	if tx.QueryRowContext(ctx, `SELECT event_id FROM m2.operations
 WHERE owner_id=$1 AND generation=$2 AND operation_id=$3 AND kind=$4 AND resource=$5
 AND binding=$6 AND event_id=$7 AND subject=$8 AND item_seq=$9 AND revision=$10 AND committed_at=$11 FOR UPDATE`,
		cmd.Actor.ID, cmd.Actor.Generation, cmd.ID, cmd.Kind, cmd.Resource, cmd.ContentBinding, event, r.Subject, r.Seq, r.Revision, r.At).
		Scan(&found) != nil || found != event {
		return none, c.Denied
	}
	return done, nil
}
func sameObjectReceipt(r, want c.Receipt) bool {
	r.At = r.At.UTC()
	want.At = want.At.UTC()
	return r == want
}

type mediaUpload struct {
	Actor  c.Actor
	Room   c.Room
	Object s.Object
}
type putBinding struct {
	Event, Object string
	Part          int
	Offset, Bytes int64
}

func (v *SQLObjects) transferResult(ctx context.Context, tx *sql.Tx, a c.Actor, done objectCompletion, take bool) (mediaUpload, error) {
	return v.lockTransfer(ctx, tx, a, done, take, false)
}

func (v *SQLObjects) lockTransfer(ctx context.Context, tx *sql.Tx, a c.Actor, done objectCompletion, take, spent bool) (mediaUpload, error) {
	if spent && (take || done.Transfer.Op != "signPart") {
		return mediaUpload{}, c.Denied
	}
	var none mediaUpload
	r := done.Receipt
	req := done.Transfer
	cmd, err := req.Command(a.Ticket, r.Command.ID)
	if err != nil || cmd != r.Command || cmd.Actor != a.Key() || r.Subject != req.Object || done.Reference != "" ||
		done.Publication != (Publication{}) || !done.Deadline.After(a.At) {
		return none, c.Denied
	}
	u, err := v.upload(ctx, tx, a, req.Object)
	if err != nil || u.Published != "" || u.Started == "" || u.Step < r.Seq || u.RoomVersion != done.RoomVersion {
		return none, c.Stale
	}
	st, err := v.pending(ctx, tx, a, u.uploadPlan)
	if err != nil || st.Balance.Version < r.Revision {
		return none, c.Denied
	}
	kind := "object.staged"
	switch req.Op {
	case "beginObject":
		if take || u.Command != cmd || u.Started != r.EventID || r.Seq != 1 || u.Finished != "" || u.Object != done.Object ||
			done.Permit != "" || !done.Deadline.Equal(u.Object.Expires) {
			return none, c.Stale
		}
	case "signPart":
		if u.Finished != "" || u.Object != done.Object || r.Seq <= 1 || done.Permit == "" {
			return none, c.Denied
		}
		var binding putBinding
		end, err := v.loadArtifact(ctx, tx, a, "put", done.Permit, r.EventID, &binding, take, spent)
		if err != nil || !end.Equal(done.Deadline) || binding != (putBinding{r.EventID, req.Object, req.Part, req.Offset, req.Bytes}) {
			return none, c.Denied
		}
	case "finishObject":
		kind = "object.ready"
		if take || u.Finished != r.EventID || r.Seq != u.Step || done.Permit != "" || !done.Deadline.Equal(u.Object.Expires) {
			return none, c.Stale
		}
		physical, err := v.reads.Lock(ctx, tx, a, u.Object.Room, req.Object)
		if err != nil || physical.Object != done.Object || physical.Room.Version != u.RoomVersion || !done.Object.Ready ||
			done.Object.Fenced || done.Object.Deleted || done.Object.Version != u.Manifest.Version {
			return none, c.Denied
		}
	default:
		return none, c.Denied
	}
	var exact bool
	if tx.QueryRowContext(ctx, `SELECT count(*)=1 AND bool_and(kind=$4 AND room='' AND subject=$5 AND revision=$6 AND message_seq=0 AND event_id<>'')
 FROM m2.changes WHERE owner_id=$1 AND generation=$2 AND source_event=$3`,
		cmd.Actor.ID, cmd.Actor.Generation, r.EventID, kind, r.Subject, r.Revision).Scan(&exact) != nil || !exact {
		return none, c.Stale
	}
	fresh, err := v.check(ctx, tx, a)
	if err != nil || !done.Deadline.After(fresh.At) {
		return none, c.Denied
	}
	if _, err = media.Start(fresh, st); err != nil {
		return none, err
	}
	if st.Room.Kind == c.Group {
		st.Room = st.Members.Room(u.Object.Kind, fresh.At)
	}
	if req.Op == "signPart" {
		permit, e := s.PutPart(fresh, st.Room, u.Object, v.reads.Zone, req.Part, done.Deadline.Sub(fresh.At))
		if e != nil || permit.Bytes != req.Bytes || permit.Offset != req.Offset || !permit.Until.Equal(done.Deadline) {
			return none, c.Denied
		}
	}
	return mediaUpload{fresh, st.Room, u.Object}, nil
}
