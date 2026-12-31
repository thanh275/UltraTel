package m3flow

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"time"
	n "ultratel.local/chat/internal/alerts"
	c "ultratel.local/chat/internal/chatcore"
	m "ultratel.local/chat/internal/messages"
	p "ultratel.local/chat/internal/profile"
	"ultratel.local/chat/internal/storage"
)

// NoticeOrigin contains only identifiers needed by the protected local
// mention verifier. The SQL projection never opens chat content.
type NoticeOrigin struct {
	Change, Source, Room, Subject string
	To, From                      c.Key
	Version, Seq, Revision        uint64
}

func (v *SQLBase) DeliveryAlert(ctx context.Context, tx *sql.Tx, a c.Actor, id string) (p.Directory, n.Event, NoticeOrigin, error) {
	fail := func(err error) (p.Directory, n.Event, NoticeOrigin, error) {
		return p.Directory{}, n.Event{}, NoticeOrigin{}, err
	}
	if !v.active(ctx) || tx == nil || !a.Registry.Current(a.Ticket) || a.At.IsZero() || !a.Key().Valid() || id == "" {
		return fail(c.Denied)
	}
	// Only an actual viewer change can initiate a notice. A global operation
	// ID, a message ID or another generation's event cannot stand in for it.
	const query = `SELECT ch.source_event,ch.room,ch.subject,ch.revision,ch.message_seq,o.owner_id,o.generation,o.kind,o.binding
 FROM m2.changes ch JOIN m2.operations o ON o.event_id=ch.source_event
 WHERE ch.owner_id=$1 AND ch.generation=$2 AND ch.event_id=$3 AND ch.subject=o.subject
 AND ch.message_seq=o.item_seq AND ch.revision=o.revision AND o.committed_at<=$4
 AND ((ch.kind='message.created' AND o.kind='sendMessage' AND o.resource=ch.room)
 OR (ch.kind='attachment.committed' AND o.kind='publishAttachment' AND o.resource=ch.room)
 OR (ch.kind='message.changed' AND o.kind='messageAction' AND o.resource=ch.subject))
 FOR SHARE OF ch,o`
	x := NoticeOrigin{Change: id, To: a.Key()}
	var action, binding string
	err := tx.QueryRowContext(ctx, query, x.To.ID, x.To.Generation, id, a.At).Scan(&x.Source, &x.Room, &x.Subject, &x.Revision, &x.Seq, &x.From.ID, &x.From.Generation, &action, &binding)
	if err == sql.ErrNoRows {
		return fail(c.Denied)
	}
	if err != nil {
		return fail(c.Unavailable)
	}
	if x.From == x.To || !x.From.Valid() || x.Subject == "" || x.Seq == 0 || x.Revision == 0 || x.Source == "" || !roomIndexPattern.MatchString(binding) {
		return fail(c.Denied)
	}
	room, g, err := v.rooms.LockRoom(ctx, tx, x.To, x.Room)
	if err != nil {
		return fail(err)
	}
	if room.Kind == c.Group {
		if g.ID != room.ID || g.Version != room.Version {
			return fail(c.Denied)
		}
		room = g.Room("", a.At)
	} else if room.Kind != c.Direct || g.ID != "" {
		return fail(c.Denied)
	}
	if room.ID != x.Room || !room.CanSee(x.From, x.Seq) || !room.CanSee(x.To, x.Seq) {
		return fail(c.Denied)
	}
	var head, policy uint64
	if tx.QueryRowContext(ctx, `SELECT head,policy_version FROM authority.room WHERE environment='staging'
 AND room_id=$1 AND revision=$2 AND head>=$3 FOR SHARE`, x.Room, room.Version, x.Seq).Scan(&head, &policy) != nil || policy == 0 {
		return fail(c.Denied)
	}
	x.Version = room.Version
	dir, err := v.rooms.liveDirectory(ctx, tx, map[c.Key]bool{x.From: true, x.To: true})
	if err != nil {
		return fail(err)
	}
	if dir.Blocked(x.From, x.To) {
		return fail(c.Denied)
	}
	rows := m.MessageRows{Ctx: ctx, Tx: tx}
	msg, err := rows.Load(x.Room, x.Subject)
	if err != nil {
		return fail(err)
	}
	visible := func(v m.Message) bool {
		return v.Policy > 0 && v.Policy <= policy && v.ContentSince > 0 && v.ContentSince <= v.Version && v.Seq <= head &&
			v.Body.Bound(v.Author, x.Room, "message") && !v.Removed && !v.Gone(a.At) && !v.Hidden[x.To] && !v.Hidden[x.From] && v.Room == room.ID &&
			room.CanSee(x.To, v.Seq) && room.CanSee(x.From, v.Seq) && !v.Sent.IsZero() && !v.Sent.After(a.At)
	}
	if !visible(msg) || msg.Seq != x.Seq || msg.Version != x.Revision {
		return fail(c.Denied)
	}
	ev := n.Event{ID: id, To: x.To, From: x.From, Room: room, Seq: x.Seq, Kind: "message", Expires: msg.Expires}
	switch action {
	case "messageAction":
		emoji := msg.Reactions[x.From]
		if msg.Author != x.To || x.Revision < 2 || emoji == "" {
			return fail(c.Denied)
		}
		want, err := baseActionBinding(m.Message{Room: x.Room, ID: x.Subject, Version: x.Revision - 1}, "react", emoji, "")
		if err != nil || want != binding {
			return fail(c.Denied)
		}
		ev.Kind = "reaction"
	case "sendMessage", "publishAttachment":
		if msg.Author != x.From || x.Revision != 1 {
			return fail(c.Denied)
		}
		if action == "publishAttachment" {
			var ok int
			if msg.Media.Grant == "" || msg.Media.Object == "" || tx.QueryRowContext(ctx, `SELECT 1 FROM m2.object_refs
 WHERE room=$1 AND message_id=$2 AND seq=$3 AND ref=$4 AND object_id=$5 AND version=1 AND NOT revoked
 AND (expires IS NULL OR expires>clock_timestamp()) AND NOT EXISTS(SELECT 1 FROM m2.object_viewer_denials
 WHERE room=$1 AND ref=$4 AND owner_id=$6 AND generation=$7) FOR SHARE`, x.Room, x.Subject, x.Seq, msg.Media.Grant, msg.Media.Object, x.To.ID, x.To.Generation).Scan(&ok) != nil || ok != 1 {
				return fail(c.Denied)
			}
		}
		if q := msg.Quote; q.Source != "" {
			if q.Source == msg.ID || q.Version == 0 || !q.Excerpt.Bound(msg.Author, x.Room, "quote") {
				return fail(c.Denied)
			}
			parent, err := rows.Load(x.Room, q.Source)
			if err != nil || !visible(parent) || parent.Seq >= msg.Seq || q.Version > parent.Version ||
				parent.ContentSince > q.Version {
				return fail(c.Denied)
			}
			ev.Reply = parent.Author == x.To
		}
	default:
		return fail(c.Denied)
	}
	if !v.active(ctx) {
		return fail(c.Unavailable)
	}
	return dir, ev, x, nil
}

func (v *SQLBase) DeliveryRoom(ctx context.Context, tx *sql.Tx, a c.Actor, id string) (RoomContent, error) {
	if !v.active(ctx) || tx == nil || !validSession(a) {
		return RoomContent{}, c.Denied
	}
	x, err := v.rooms.LockContent(ctx, tx, a, id, "")
	if err != nil || !v.active(ctx) || x.Room.Check(a) != nil || x.Room.ID != id {
		return RoomContent{}, c.Denied
	}
	return x, nil
}

// Keep the original object-grant scope hash, media checks and reference
// binding. No alternate lease, caller-supplied object or expiry extension.
func (v *SQLBase) DeliveryRead(ctx context.Context, tx *sql.Tx, a c.Actor, id string, want storage.Permit) error {
	ttl := want.Until.Sub(a.At)
	if !v.active(ctx) || tx == nil || !validSession(a) || ttl <= 0 || ttl > 5*time.Minute || want.Method != "GET" {
		return c.Denied
	}
	row, state, grant, err := v.objects.reads.ResolveRead(ctx, tx, a, id, want.Reference)
	if err != nil || row.Link || state.Room.ID != id || row.Reference.ID != want.Reference || !v.active(ctx) {
		return c.Denied
	}
	got, err := Read(a, row, state, grant, ttl)
	if err != nil || !got.Until.Equal(want.Until) {
		return c.Denied
	}
	got.Until = want.Until
	if got != want || !v.active(ctx) || !v.deliveryLease(ctx, tx, a, state.Room, want.Until) {
		return c.Denied
	}
	return nil
}

// RoomDB.ReadObject reserves a private media fence in authority.lease.
// This handoff is separate from the HTTP readSealedBlock token. A matching
// grant or a matching viewer alone cannot stand in for a live reservation.
func (v *SQLBase) deliveryLease(ctx context.Context, tx *sql.Tx, a c.Actor, room c.Room, end time.Time) bool {
	t, k := a.Ticket, a.Key()
	digest := sha256.Sum256([]byte(t.Session))
	var group any
	if room.Kind == c.Group {
		group = room.ID
	}
	var ref string
	var deadline time.Time
	const q = `SELECT l.reference,l.valid_until FROM authority.lease l
 JOIN authority.device d ON (l.environment,l.account_id,l.generation,l.device_id,l.device_epoch,l.issued_epoch)=
 (d.environment,d.account_id,d.generation,d.device_id,d.device_epoch,d.issued_epoch)
 JOIN d1.accounts o ON (o.id,o.generation,o.epoch)=(d.account_id,d.generation,d.issued_epoch)
 WHERE l.environment='staging' AND l.domain='media' AND l.account_id=$1 AND l.generation=$2
 AND l.device_id=$3 AND l.device_epoch=$4 AND d.pin_epoch=$5 AND d.session_digest=$6
 AND l.room_id=$7 AND l.group_id IS NOT DISTINCT FROM $8::text
 AND l.revoked_at IS NULL AND l.valid_until>= $9 AND l.valid_until<=d.valid_until
 AND NOT d.revoked AND NOT d.remote_locked AND d.unlocked AND o.status='active'
 AND (d.blocked_until IS NULL OR d.blocked_until<=clock_timestamp())
 AND NOT EXISTS(SELECT FROM authority.retired z WHERE (z.environment,z.account_id,z.generation)=(d.environment,d.account_id,d.generation))
 AND current_setting('transaction_isolation')='serializable' AND NOT pg_is_in_recovery()
 AND clock_timestamp()<$9 ORDER BY l.valid_until DESC,l.reference LIMIT 1 FOR SHARE OF l,d,o`
	if v.rooms.Environment != "staging" || tx.QueryRowContext(ctx, q, k.ID, k.Generation, t.Scope.Device, t.Epoch, t.Scope.PinEpoch, digest[:], room.ID, group, end).Scan(&ref, &deadline) != nil ||
		ref == "" || end.After(deadline) || !v.active(ctx) {
		return false
	}
	var now time.Time
	return tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now) == nil && !now.Before(a.At) && now.Before(end) && v.active(ctx) && ctx.Err() == nil && time.Now().Before(end)
}
