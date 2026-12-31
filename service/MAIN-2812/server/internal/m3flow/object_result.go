package m3flow

import (
	"context"
	"database/sql"
	"time"

	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
	s "ultratel.local/chat/internal/storage"
)

type publicationIndex struct {
	Receipt     c.Receipt
	Publication Publication
	Envelope    c.Sealed
	Reference   string
	Object      s.Object
	Expires     time.Time
	LeaseUntil  time.Time
}

func (v *SQLObjects) published(ctx context.Context, tx *sql.Tx, a c.Actor, d objectCompletion) (time.Time, error) {
	var zero time.Time
	r, p := d.Receipt, d.Publication
	cmd, err := p.Command(a.Ticket, r.Command.ID)
	if err != nil || r.Command != cmd || d.Transfer != (TransferRequest{}) || d.Permit != "" || p.Version != d.RoomVersion ||
		p.Object != d.Object.ID || d.Reference == "" || d.Reference == p.Source {
		return zero, c.Stale
	}
	if err = v.rooms.CheckPublicationReplay(ctx, tx, a, r, v.reads); err != nil {
		return zero, err
	}
	var sealed []byte
	var expires sql.NullTime
	var leaseUntil time.Time
	var leaseVersion uint64
	scope, err := readScopeHash(a.Ticket)
	if err != nil {
		return zero, err
	}
	if tx.QueryRowContext(ctx, `SELECT i.sealed,i.expires,l.ref_version,l.until_at FROM authority.object_publication i
 JOIN m2.reference_leases l ON l.ref=i.envelope AND l.room=i.room
 WHERE i.environment=$1 AND i.zone=$2 AND i.event_id=$3 AND i.room=$4 AND i.ref=$5 AND i.message_id=$6
 AND i.item_seq=$7 AND i.envelope=$8 AND l.owner_id=$9 AND l.generation=$10 AND l.scope_hash=$11
 AND l.purpose='attachment_message' AND l.revoked AND l.until_at>$12`,
		v.rooms.Environment, v.reads.Zone, r.EventID, p.Room, d.Reference, r.Subject, r.Seq, p.Envelope,
		cmd.Actor.ID, cmd.Actor.Generation, scope, r.At).Scan(&sealed, &expires, &leaseVersion, &leaseUntil) != nil {
		return zero, c.Denied
	}
	var index publicationIndex
	if v.reveal(ctx, v.aad("publication_index", r.EventID, scope), sealed, &index) != nil ||
		!sameObjectReceipt(index.Receipt, r) || index.Publication != p || index.Reference != d.Reference ||
		index.Envelope.Version != leaseVersion || !index.LeaseUntil.Equal(leaseUntil) ||
		index.Object != d.Object || !index.Envelope.Bound(cmd.Actor, p.Room, "message") || index.Envelope.Ref != p.Envelope ||
		!index.Expires.Equal(d.Deadline) || !expires.Time.Equal(index.Expires.UTC().Truncate(time.Microsecond)) {
		return zero, c.Stale
	}
	row, state, grant, err := v.reads.ResolveRead(ctx, tx, a, p.Room, d.Reference)
	if err != nil || state.Object != d.Object || row.Message.ID != r.Subject || row.Message.Seq != r.Seq ||
		!row.Message.Expires.Equal(index.Expires) || row.Message.Version == 1 && row.Message.Body != index.Envelope {
		return zero, c.Denied
	}
	fresh, err := v.check(ctx, tx, a)
	if err != nil {
		return zero, err
	}
	permit, err := Read(fresh, row, state, grant, 5*time.Minute)
	if err != nil || !permit.Until.UTC().Truncate(time.Microsecond).After(fresh.At) {
		return zero, c.Denied
	}
	return permit.Until, nil
}

// CheckObjectReplay is chained after the existing replay policy. It
// neither restages a write nor renews an expired upload or grant.
func (v *SQLObjects) CheckObjectReplay(ctx context.Context, tx *sql.Tx, a c.Actor, r c.Receipt) error {
	switch r.Command.Kind {
	case "beginObject", "signPart", "finishObject", "publishAttachment":
	default:
		return c.Invalid
	}
	_, _, err := v.result(ctx, tx, a, r)
	return err
}
func (v *SQLObjects) result(ctx context.Context, tx *sql.Tx, a c.Actor, r c.Receipt) (ObjectResult, time.Time, error) {
	var none ObjectResult
	var end time.Time
	fresh, err := v.check(ctx, tx, a)
	if err != nil {
		return none, end, err
	}
	d, err := v.completion(ctx, tx, fresh, r.EventID)
	if err != nil || !sameObjectReceipt(r, d.Receipt) {
		return none, end, c.Denied
	}
	out := ObjectResult{Ticket: a.Ticket, Receipt: r, Object: d.Object.ID}
	if r.Command.Kind == "publishAttachment" {
		end, err = v.published(ctx, tx, fresh, d)
		if err != nil {
			return none, end, err
		}
		out.Reference, out.Source = d.Reference, d.Publication.Source
	} else {
		if _, err = v.transferResult(ctx, tx, fresh, d, false); err != nil {
			return none, end, err
		}
		end = d.Deadline
		if r.Command.Kind == "finishObject" {
			// Numeric API version is the authoritative finished-row revision.
			// The independent opaque bucket version remains private.
			if tx.QueryRowContext(ctx, `SELECT revision FROM authority.finished_object WHERE
 environment=$1 AND zone=$2 AND object_id=$3 AND object_version=$4 AND revision=1 FOR UPDATE`,
				v.rooms.Environment, v.reads.Zone, d.Object.ID, d.Object.Version).Scan(&out.Version) != nil {
				return none, end, c.Stale
			}
		} else {
			out.Deadline, out.Permit = end, d.Permit
		}
	}
	final, err := v.check(ctx, tx, fresh)
	if err != nil || !end.After(final.At) {
		return none, end, c.Denied
	}
	out.Current = true
	return out, end, nil
}
func (v *SQLObjects) Result(ctx context.Context, t devices.Ticket, r c.Receipt) (ObjectResult, error) {
	var out ObjectResult
	err := v.within(ctx, t, func(tx *sql.Tx, a c.Actor) (time.Time, error) {
		var end time.Time
		var err error
		out, end, err = v.result(ctx, tx, a, r)
		return end, err
	})
	if err != nil {
		return ObjectResult{}, err
	}
	return out, nil
}

// UsePart spends the exact one-use SQL permit before dispatch. The
// private gateway rechecks the current R2 lease at handoff. Never retry
// a consumed permit on unknown commit or ambiguous transport failure.
func (v *SQLObjects) UsePart(ctx context.Context, t devices.Ticket, handle string, g *s.PrivateGateway) error {
	if !v.active(ctx) || !transferClean(handle) || g == nil || !g.BoundFor(v.rooms.Environment, v.reads.Zone) {
		return c.Denied
	}
	var done objectCompletion
	err := v.within(ctx, t, func(tx *sql.Tx, a c.Actor) (time.Time, error) {
		scope, err := readScopeHash(t)
		if err != nil {
			return time.Time{}, err
		}
		var event string
		if tx.QueryRowContext(ctx, `SELECT event_id FROM authority.object_artifact WHERE environment=$1 AND zone=$2
 AND purpose='put' AND handle=$3 AND scope_hash=$4 AND until_at>clock_timestamp() AND used_at IS NULL`,
			v.rooms.Environment, v.reads.Zone, handle, scope).Scan(&event) != nil {
			return time.Time{}, c.Denied
		}
		done, err = v.completion(ctx, tx, a, event)
		if err != nil || done.Permit != handle || done.Receipt.Command.Kind != "signPart" {
			return time.Time{}, c.Denied
		}
		_, err = v.transferResult(ctx, tx, a, done, true)
		return done.Deadline, err
	})
	if err != nil {
		return err
	}
	// A successful commit deliberately burned the grant. Membership, quota
	// and policy can change in the gap. Reopen the exact sealed artifact in a
	// fresh locked transaction and keep those locks through synchronous use.
	// No failure in this second transaction can unspend the first one.
	if !v.Current(ctx, t) || !done.Deadline.After(time.Now()) {
		return c.Denied
	}
	return v.withinObject(ctx, t, true, func(tx *sql.Tx, a c.Actor) (time.Time, error) {
		selected, err := v.lockTransfer(ctx, tx, a, done, false, true)
		if err != nil {
			return time.Time{}, err
		}
		current := func() bool {
			if !v.Current(ctx, t) || !done.Deadline.After(time.Now()) {
				return false
			}
			now, e := v.check(ctx, tx, selected.Actor)
			return e == nil && now.Ticket == t && done.Deadline.After(now.At) && ctx.Err() == nil
		}
		if !current() {
			return time.Time{}, c.Denied
		}
		if err = g.PutPartWithCurrent(selected.Actor, selected.Room, selected.Object, done.Transfer.Part, done.Deadline.Sub(selected.Actor.At), current); err != nil {
			return time.Time{}, err
		}
		if !current() {
			return time.Time{}, c.Denied
		}
		return done.Deadline, nil
	})
}
