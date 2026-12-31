package m3flow

import (
	"context"
	"database/sql"
	"time"

	c "ultratel.local/chat/internal/chatcore"
)

type publicationLink struct {
	ref, object, kind string
	size              int64
	saved             bool
}

// The operation records the message, while the publisher's quota change
// records its independent logical reference. Both changes must belong to
// this event. Count candidates before checking their contents so a second,
// conflicting change or reference never disappears behind a matching one.
func (v RoomRows) publicationReference(ctx context.Context, tx *sql.Tx, r c.Receipt) (publicationLink, error) {
	const query = `SELECT q.ref_id, q.object_id, q.kind, q.byte_count, q.saved,
		m.room=o.resource AND m.subject=o.subject AND m.message_seq=o.item_seq AND m.revision=o.revision
		AND b.room='' AND b.subject=q.ref_id AND b.message_seq=0 AND b.revision>0
		AND m.event_id<>'' AND b.event_id<>'' AND m.seq<b.seq
		AND x.ref=q.ref_id AND x.message_id=o.subject AND x.seq=o.item_seq
		AND x.version=1 AND x.object_id=q.object_id AND NOT x.revoked
	FROM m2.operations o
	JOIN m2.changes m ON m.source_event=o.event_id AND m.owner_id=o.owner_id
		AND m.generation=o.generation AND m.kind='attachment.committed'
	JOIN m2.changes b ON b.source_event=o.event_id AND b.owner_id=o.owner_id
		AND b.generation=o.generation AND b.kind='quota.changed'
	JOIN m2.quota_charges q ON q.environment=$10 AND q.owner_id=o.owner_id AND q.generation=o.generation
		AND q.room_id=o.resource AND q.message_id=o.subject AND q.message_seq=o.item_seq
		AND q.sent_at=o.committed_at AND q.sent_tail=0
	JOIN m2.object_refs x ON x.room=o.resource AND (x.message_id=o.subject OR x.seq=o.item_seq)
	JOIN authority.room h ON h.environment=q.environment AND h.room_id=o.resource AND h.head>=o.item_seq
	WHERE o.owner_id=$1 AND o.generation=$2 AND o.operation_id=$3 AND o.kind='publishAttachment'
		AND o.resource=$4 AND o.binding=$5 AND o.event_id=$6 AND o.subject=$7 AND o.item_seq=$8
		AND o.revision=1 AND o.committed_at=$9
	LIMIT 2 FOR UPDATE OF o,q,x`
	cmd := r.Command
	rows, err := tx.QueryContext(ctx, query, cmd.Actor.ID, cmd.Actor.Generation, cmd.ID,
		cmd.Resource, cmd.ContentBinding, r.EventID, r.Subject, r.Seq, r.At, v.Environment)
	if err != nil {
		return publicationLink{}, c.Unavailable
	}
	defer rows.Close()
	var link publicationLink
	var exact bool
	if rows.Next() {
		if err := rows.Scan(&link.ref, &link.object, &link.kind, &link.size, &link.saved, &exact); err != nil {
			return publicationLink{}, c.Unavailable
		}
		if rows.Next() {
			return publicationLink{}, c.Denied
		}
	}
	if rows.Err() != nil || rows.Close() != nil || ctx.Err() != nil {
		return publicationLink{}, c.Unavailable
	}
	if !exact {
		return publicationLink{}, c.Denied
	}
	return link, nil
}

// CheckPublicationReplay uses the caller's SQLAtom. The original publisher
// must still be able to read this exact destination with the current ticket.
// A forwarded object's physical owner and origin may differ from the publisher.
func (v RoomRows) CheckPublicationReplay(ctx context.Context, tx *sql.Tx, a c.Actor, r c.Receipt, objects ObjectReadRows) error {
	cmd := r.Command
	if !v.Configured() || objects.Lock == nil || objects.Zone == "" {
		return c.Unavailable
	}
	if cmd.Kind != "publishAttachment" || cmd.Actor != a.Key() || !validPublicationID(cmd.ID) ||
		!validPublicationID(cmd.Resource) || !roomIndexPattern.MatchString(cmd.ContentBinding) ||
		r.EventID == "" || r.Subject == "" || r.Seq == 0 || r.Seq > roomLimit || r.Revision != 1 ||
		r.At.IsZero() || r.At.After(a.At) {
		return c.Denied
	}
	current, err := v.refresh(ctx, tx, a)
	if err != nil {
		return err
	}
	link, err := v.publicationReference(ctx, tx, r)
	if err != nil {
		return err
	}
	row, state, grant, err := objects.ResolveRead(ctx, tx, current, cmd.Resource, link.ref)
	if err != nil {
		return err
	}
	msg, ref, obj := row.Message, row.Reference, state.Object
	if msg.ID != r.Subject || msg.Room != cmd.Resource || msg.Seq != r.Seq || msg.Version < r.Revision ||
		msg.Author != cmd.Actor || msg.ClientID != cmd.ID || !msg.Sent.Equal(r.At) ||
		!msg.Body.Bound(cmd.Actor, cmd.Resource, "message") || msg.Kind != link.kind ||
		ref.ID != link.ref || ref.Object != link.object || !ref.Expires.Equal(msg.Expires.UTC().Truncate(time.Microsecond)) ||
		obj.Kind != link.kind || obj.Plain != link.size || !obj.Owner.Valid() || obj.Room == "" ||
		state.Room.Kind == c.Official || link.saved != (state.Room.Kind == c.Saved) {
		return c.Denied
	}
	// Opening the physical record may have waited. Recheck the locked
	// grant, visibility and deadlines at the refreshed time without issuing
	// a lease or extending the grant.
	fresh, err := v.refresh(ctx, tx, current)
	if err != nil {
		return err
	}
	permit, err := Read(fresh, row, state, grant, 5*time.Minute)
	if err != nil || !permit.Until.UTC().Truncate(time.Microsecond).After(fresh.At) || ctx.Err() != nil {
		return c.Denied
	}
	return nil
}
