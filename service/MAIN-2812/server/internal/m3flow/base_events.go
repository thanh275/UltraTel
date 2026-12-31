package m3flow

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"slices"
	"time"

	c "ultratel.local/chat/internal/chatcore"
	m "ultratel.local/chat/internal/messages"
	r "ultratel.local/chat/internal/retention"
	sy "ultratel.local/chat/internal/sync"
)

// Validate the committed permission and its unique journal event without
// requiring the historical ticket to remain valid for local invalidation.
// A later revision can supersede a personal hide. Never accept a rollback
// or a different image at the exact authorized revision.
func (v *SQLBase) cleanupJournal(ctx context.Context, tx *sql.Tx, w cleanupWork, sealed []byte, receipt *c.Receipt) error {
	t := w.Plan.Marker
	if !v.active(ctx) || tx == nil || t.Revision < 2 || t.Through == 0 || t.Reason != "manual" || t.DropRow ||
		!roomKeyValid(w.Actor) || len(w.Plan.Invalidate) == 0 || t.Scope != "self" && t.Scope != "all" ||
		t.Scope == "self" && t.Viewer != w.Actor || t.Scope == "all" && t.Viewer != (c.Key{}) {
		return c.Denied
	}
	hash, err := baseActionBinding(m.Message{ID: t.ID, Room: t.Room, Version: t.Revision - 1}, "remove", "", t.Scope)
	if err != nil || hash != w.Binding {
		return c.Denied
	}
	const source = `SELECT count(*),COALESCE(min(o.operation_id),''),COALESCE(min(o.event_id),'')
 FROM authority.message_cleanup d JOIN authority.message_permission p USING(environment,room,message_id,revision)
 JOIN m2.operations o ON o.owner_id=d.owner_id AND o.generation=d.generation
 JOIN m2.message_rows m ON m.room=d.room AND m.id=d.message_id AND m.seq=d.seq
 CROSS JOIN LATERAL (SELECT convert_from(m.encoded,'UTF8')::jsonb AS value) j
 WHERE d.environment=$1 AND d.room=$2 AND d.message_id=$3 AND d.revision=$4 AND d.seq=$5 AND d.owner_id=$6
 AND d.generation=$7 AND d.scope_hash=$8 AND d.visibility=$9 AND d.binding=$10 AND d.created_at=$11
 AND d.state_hash=$12 AND d.sealed=$13 AND d.created_at<=clock_timestamp()
 AND d.xmin<>pg_current_xact_id()::xid AND p.xmin<>pg_current_xact_id()::xid AND o.xmin<>pg_current_xact_id()::xid
 AND p.seq=d.seq AND p.owner_id=d.owner_id AND p.generation=d.generation AND p.scope_hash=d.scope_hash
 AND p.visibility=d.visibility AND p.accepted_at=d.created_at AND p.allowed=jsonb_build_array(d.binding)
 AND m.xmin<>pg_current_xact_id()::xid
 AND (m.revision=d.revision AND sha256(m.encoded)=d.state_hash OR m.revision>d.revision
  AND j.value @> jsonb_build_object('ID',d.message_id,'Room',d.room,'Seq',d.seq,'Version',m.revision)
  AND (j.value @> '{"Expired":true}' OR j.value @> '{"Removed":true}'
   OR d.visibility='self' AND j.value->'Hidden' @> jsonb_build_array(jsonb_build_object('Value',true,
    'Key',jsonb_build_object('ID',d.owner_id,'Generation',d.generation)))))
 AND o.kind='removeMessage' AND o.resource=d.message_id AND o.subject=d.message_id AND o.binding=d.binding
 AND o.committed_at=d.created_at AND o.item_seq=d.seq AND o.revision=d.revision
 AND EXISTS(SELECT FROM m2.changes ch WHERE ch.source_event=o.event_id
  HAVING count(*) FILTER(WHERE ch.owner_id=o.owner_id AND ch.generation=o.generation)=1
  AND count(*)=count(DISTINCT (ch.owner_id,ch.generation)) AND (d.visibility<>'self' OR count(*)=1)
  AND bool_and(ch.xmin<>pg_current_xact_id()::xid AND ch.kind='message.removed' AND ch.room=d.room AND ch.subject=d.message_id
   AND ch.message_seq=d.seq AND ch.revision=d.revision AND ch.event_id<>'' AND ch.owner_id ~ '^[A-Za-z0-9_-]{1,96}$')
  AND p.audience=sha256(convert_to(string_agg(ch.owner_id||':'||ch.generation::text,
   ',' ORDER BY ch.owner_id COLLATE "C",ch.generation),'UTF8')))`
	var count int
	var key, event string
	if tx.QueryRowContext(ctx, source, v.rooms.Environment, t.Room, t.ID, t.Revision, t.Through, w.Actor.ID, w.Actor.Generation,
		w.Scope[:], t.Scope, hash, w.Accepted, w.State[:], sealed).Scan(&count, &key, &event) != nil || !v.active(ctx) {
		return c.Unavailable
	}
	if count != 1 || key == "" || event == "" || receipt != nil && (receipt.Command.ID != key || receipt.EventID != event ||
		receipt.Command.ContentBinding != hash || !receipt.At.Equal(w.Accepted)) {
		return c.Denied
	}
	return nil
}

// ApplyCleanup is for the dedicated local consumer of manual deletion
// work. It may only stage local invalidations in this supplied transaction.
// The worker must roll back on error, including failure of the final CAS.
// A retired actor is not reopened to invalidate old projections.
func (v *SQLBase) ApplyCleanup(ctx context.Context, tx *sql.Tx, stage func(context.Context, *sql.Tx, r.Clean) error) (bool, error) {
	if !v.active(ctx) || tx == nil || stage == nil {
		return false, c.Unavailable
	}
	var control uint64
	if tx.QueryRowContext(ctx, `SELECT revision FROM d1.control WHERE environment=$1 AND singleton
 AND current_setting('transaction_isolation')='serializable' AND NOT pg_is_in_recovery()`, v.rooms.Environment).
		Scan(&control) != nil || control == 0 || control > roomLimit {
		return false, c.Denied
	}
	var actor c.Key
	var scope, sealed []byte
	var room, id, visibility string
	var revision, seq uint64
	var at time.Time
	const claim = `SELECT room,message_id,revision,seq,owner_id,generation,scope_hash,visibility,sealed,created_at
 FROM authority.message_cleanup WHERE environment=$1 AND delivered_at IS NULL
 AND xmin<>pg_current_xact_id()::xid AND created_at<=clock_timestamp()
 ORDER BY created_at,room,message_id,revision LIMIT 1 FOR UPDATE SKIP LOCKED`
	err := tx.QueryRowContext(ctx, claim, v.rooms.Environment).Scan(&room, &id, &revision, &seq, &actor.ID, &actor.Generation,
		&scope, &visibility, &sealed, &at)
	if err == sql.ErrNoRows && v.active(ctx) {
		return false, nil
	}
	if err != nil || !v.active(ctx) {
		return false, c.Unavailable
	}
	if len(scope) != 32 || !roomKeyValid(actor) || revision < 2 || seq == 0 {
		return false, c.Stale
	}
	var work cleanupWork
	if err = v.vault.reveal(ctx, v.aad("cleanup", []any{room, id, revision, scope}), sealed, &work); err != nil {
		return false, err
	}
	marker := work.Plan.Marker
	if work.Actor != actor || work.Scope != [32]byte(scope) || !work.Accepted.Equal(at) ||
		marker.Room != room || marker.ID != id || marker.Revision != revision || marker.Through != seq || marker.Scope != visibility {
		return false, c.Denied
	}
	if err = v.cleanupJournal(ctx, tx, work, sealed, nil); err != nil {
		return false, err
	}
	plan := work.Plan
	plan.Invalidate = slices.Clone(plan.Invalidate)
	if stage(ctx, tx, plan) != nil || !v.active(ctx) {
		return false, c.Unavailable
	}
	if err = v.cleanupJournal(ctx, tx, work, sealed, nil); err != nil {
		return false, err
	}
	if err = roomExec(ctx, tx, `UPDATE authority.message_cleanup SET delivered_at=clock_timestamp()
 WHERE environment=$1 AND room=$2 AND message_id=$3 AND revision=$4 AND delivered_at IS NULL AND sealed=$5
 AND binding=$6 AND state_hash=$7 AND created_at=$8 AND created_at<=clock_timestamp()`,
		v.rooms.Environment, room, id, revision, sealed, work.Binding, work.State[:], work.Accepted); err != nil {
		return false, err
	}
	if !v.active(ctx) {
		return false, c.Unavailable
	}
	return true, nil
}

type baseAudience struct {
	room      string
	recipient c.Key
}

// The operation contains no room for an edit, receipt or removal. Require
// exactly one room and one matching change per recipient. A receipt goes
// only to the author. Extra draft and mute changes have independent kinds.
func (b *baseTx) audience(r c.Receipt, kind string) (baseAudience, error) {
	var none, out baseAudience
	cmd := r.Command
	seq := uint64(0)
	switch cmd.Kind {
	case "sendMessage", "removeMessage", "editMessage", "messageAction", "messageReceipt":
		if r.Seq == 0 {
			return none, c.Denied
		}
		seq = r.Seq
	}
	const query = `SELECT COALESCE(min(ch.room),''),count(*),count(DISTINCT ch.room),
 count(DISTINCT (ch.owner_id,ch.generation)),count(*) FILTER(WHERE ch.owner_id=$1 AND ch.generation=$2),
 COALESCE(min(ch.owner_id),''),COALESCE(min(ch.generation),0),
 COALESCE(bool_and(ch.event_id<>'' AND ch.subject=o.subject AND ch.revision=o.revision AND ch.message_seq=$11),false)
 FROM m2.operations o JOIN m2.changes ch ON ch.source_event=o.event_id AND ch.kind=$10
 WHERE o.owner_id=$1 AND o.generation=$2 AND o.operation_id=$3 AND o.kind=$4 AND o.resource=$5 AND o.binding=$6
 AND o.event_id=$7 AND o.subject=$8 AND o.item_seq=$9 AND o.revision=$12 AND o.committed_at=$13
 AND NOT EXISTS (SELECT FROM m2.changes z WHERE z.source_event=o.event_id AND z.kind<>$10
 AND NOT (z.owner_id=$1 AND z.generation=$2 AND z.room=o.resource AND z.subject=o.resource AND z.revision>0
 AND z.message_seq=0 AND ((o.kind='sendMessage' AND z.kind='draft.changed') OR (o.kind='setFlags' AND z.kind='settings.changed'))))`
	var count, rooms, unique, self int64
	var exact bool
	err := b.tx.QueryRowContext(b.ctx, query, cmd.Actor.ID, cmd.Actor.Generation, cmd.ID, cmd.Kind, cmd.Resource, cmd.ContentBinding, r.EventID,
		r.Subject, r.Seq, kind, seq, r.Revision, r.At).Scan(&out.room, &count, &rooms, &unique, &self, &out.recipient.ID, &out.recipient.Generation, &exact)
	if err != nil || !b.service.active(b.ctx) {
		return none, c.Unavailable
	}
	if !exact || count == 0 || rooms != 1 || unique != count {
		return none, c.Denied
	}
	if cmd.Kind == "messageReceipt" {
		if self != 0 || count != 1 || !roomKeyValid(out.recipient) {
			return none, c.Denied
		}
	} else if self != 1 {
		return none, c.Denied
	}
	switch cmd.Kind {
	case "reserveSpace", "alertSettings":
		if out.room != "" || count != 1 || r.Seq != 0 {
			return none, c.Denied
		}
	default:
		if !privateRouteID.MatchString(out.room) {
			return none, c.Denied
		}
	}
	return out, nil
}

// Replay authenticates the completed permission, without trying to spend
// the revoked leases again or replacing the original result.
func (b *baseTx) replayUse(a c.Actor, r c.Receipt, x RoomContent, msg m.Message) error {
	cmd := r.Command
	scope, err := readScopeHash(a.Ticket)
	if err != nil {
		return err
	}
	var sealed, issuance []byte
	var event, body string
	const query = `SELECT use_sealed,sha256(sealed),COALESCE(send_event,''),ref FROM authority.message_material
 WHERE environment=$1 AND owner_id=$2 AND generation=$3 AND operation_id=$4 AND kind=$5 AND binding=$6
 AND scope_hash=$7 AND room=$8 AND accepted_at=$9 AND message_id=$10 AND seq=$11 AND revision=$12 AND NOT revoked FOR UPDATE`
	if b.tx.QueryRowContext(b.ctx, query, b.service.rooms.Environment, a.Key().ID, a.Key().Generation, cmd.ID, cmd.Kind,
		cmd.ContentBinding, scope, msg.Room, r.At, msg.ID, r.Seq, r.Revision).Scan(&sealed, &issuance, &event, &body) != nil || len(issuance) != 32 {
		return c.Denied
	}
	var use baseUse
	if err = b.service.vault.reveal(b.ctx, b.service.aad("use", []any{scope, cmd, issuance}), sealed, &use); err != nil {
		return err
	}
	digest, err := baseContent(msg)
	if err != nil || digest != use.Content || use.Command != cmd || use.Scope != [32]byte(scope) || use.Room != msg.Room || use.ID != msg.ID || use.Seq != r.Seq ||
		use.Revision != r.Revision || !use.Accepted.Equal(r.At) || use.Event != event || msg.Author != a.Key() ||
		msg.ContentSince != r.Revision || msg.ContentSince > msg.Version || msg.Body.Ref != body {
		return c.Denied
	}
	if cmd.Kind == "sendMessage" {
		if event != r.EventID || r.Revision != 1 || msg.ClientID != cmd.ID || !msg.Sent.Equal(r.At) || !copyClass(msg.Kind, use.Class) {
			return c.Denied
		}
	} else if event != "" || !msg.Edited.Equal(r.At) || !copyClass("text", use.Class) {
		return c.Stale
	}
	current, err := b.fresh(a)
	if err != nil {
		return err
	}
	if x.Room.Kind == c.Group && cmd.Kind == "editMessage" && msg.Kind != "text" && !x.Group.Can(a.Key(), msg.Kind, c.Key{}, current.At) {
		return c.Denied
	}
	x.Room = baseGroupRoom(x, current, use.Class)
	return baseDestination(current, x, use.Class, msg.Seq, 0)
}

func (b *baseTx) replayRemoval(a c.Actor, r c.Receipt, x RoomContent, msg m.Message) error {
	scope, err := mutationScope(b.service.rooms.Environment, a.Ticket)
	if err != nil {
		return err
	}
	var work cleanupWork
	var sealed []byte
	var visibility string
	const query = `SELECT sealed,visibility FROM authority.message_cleanup WHERE environment=$1 AND room=$2 AND message_id=$3
 AND revision=$4 AND seq=$5 AND owner_id=$6 AND generation=$7 AND scope_hash=$8 AND created_at=$9`
	if b.tx.QueryRowContext(b.ctx, query, b.service.rooms.Environment, msg.Room, msg.ID, r.Revision, r.Seq, a.Key().ID, a.Key().Generation,
		scope, r.At).Scan(&sealed, &visibility) != nil {
		return c.Denied
	}
	if err = b.service.vault.reveal(b.ctx, b.service.aad("cleanup", []any{msg.Room, msg.ID, r.Revision, scope}), sealed, &work); err != nil {
		return err
	}
	t := work.Plan.Marker
	if t.Room != msg.Room || t.ID != msg.ID || t.Through != msg.Seq || t.Revision != r.Revision || t.Reason != "manual" || t.DropRow ||
		t.Scope != visibility || work.Actor != a.Key() || work.Scope != [32]byte(scope) || !work.Accepted.Equal(r.At) {
		return c.Denied
	}
	if visibility == "self" {
		if t.Viewer != a.Key() || msg.Removed || !msg.Hidden[a.Key()] {
			return c.Stale
		}
	} else if visibility != "all" || !msg.Removed || t.Viewer != (c.Key{}) {
		return c.Stale
	} else if x.Route != nil && (x.Route.Frozen || msg.Seq <= x.Route.Seq) {
		// A later route boundary closes the global path on replay too.
		// A strictly personal retirement stays local to its original actor.
		return c.Denied
	}
	if err = b.service.cleanupJournal(b.ctx, b.tx, work, sealed, &r); err != nil {
		return err
	}
	return b.terminal(msg.Expires)
}

func (b *baseTx) replayAction(a c.Actor, r c.Receipt, x RoomContent, msg m.Message) error {
	scope, err := mutationScope(b.service.rooms.Environment, a.Ticket)
	if err != nil {
		return err
	}
	var valid bool
	const query = `SELECT allowed ? $9::text FROM authority.message_permission
 WHERE environment=$1 AND room=$2 AND message_id=$3 AND revision=$4 AND owner_id=$5 AND generation=$6
 AND scope_hash=$7 AND accepted_at=$8 AND visibility='' AND seq=$10
 AND device_id=$11 AND device_epoch=$12 AND pin_epoch=$13`
	if b.tx.QueryRowContext(b.ctx, query, b.service.rooms.Environment, msg.Room, msg.ID, r.Revision, a.Key().ID, a.Key().Generation,
		scope, r.At, r.Command.ContentBinding, msg.Seq, a.Ticket.Scope.Device, a.Ticket.Epoch, a.Ticket.Scope.PinEpoch).Scan(&valid) != nil || !valid {
		return c.Denied
	}
	fresh, err := b.fresh(a)
	if err != nil {
		return err
	}
	old := m.Message{ID: msg.ID, Room: msg.Room, Version: r.Revision - 1}
	action, value, visibility := "react", msg.Reactions[a.Key()], ""
	for _, op := range []string{"pin", "unpin"} {
		for _, v := range []string{"self", "all"} {
			hash, err := baseActionBinding(old, op, "", v)
			if err != nil {
				return err
			}
			if hash == r.Command.ContentBinding {
				action, value, visibility = op, "", v
			}
		}
	}
	if x.Route != nil && visibility != "self" && (x.Route.Frozen || msg.Seq <= x.Route.Seq) {
		return c.Denied
	}
	room := x.Room
	if action == "react" {
		room = baseGroupRoom(x, fresh, "emoji")
	} else if room.Kind == c.Group && !x.Group.Can(a.Key(), "pin", c.Key{}, fresh.At) {
		return c.Denied
	}
	if _, err = m.Interact(fresh, x.Directory, room, msg, msg.Version, action, value, visibility); err != nil {
		return err
	}
	return nil
}

func receiptAllowed(a c.Actor, r c.Receipt, x RoomContent, msg m.Message) bool {
	for _, status := range []string{"delivered", "read"} {
		for _, revision := range []uint64{r.Revision - 1, r.Revision} {
			if revision == 0 {
				continue
			}
			data, err := json.Marshal([]any{"M2", "messageReceipt", msg.ID, map[string]any{"chat": msg.Room, "revision": revision, "receipt": status}})
			digest := sha256.Sum256(data)
			if err != nil || hex.EncodeToString(digest[:]) != r.Command.ContentBinding {
				continue
			}
			got := msg.Receipts[a.Key()]
			if got != status && got != "read" {
				return false
			}
			_, err = m.Acknowledge(a, x.Directory, x.Room, msg, msg.Version, status, false)
			return err == nil
		}
	}
	return false
}

func (b *baseTx) replayMessage(a c.Actor, r c.Receipt, audience baseAudience) error {
	cmd := r.Command
	if cmd.Kind == "sendMessage" && cmd.Resource != audience.room || cmd.Kind != "sendMessage" && cmd.Resource != r.Subject {
		return c.Denied
	}
	x, err := b.content(a, audience.room, "")
	if err != nil {
		return err
	}
	msg, err := b.rows().Load(x.Room.ID, r.Subject)
	if err != nil {
		return err
	}
	if msg.Seq != r.Seq || msg.Seq > x.Through || msg.Version < r.Revision || msg.Sent.After(r.At) || !msg.Access(a, x.Room) {
		return c.Denied
	}
	if cmd.Kind == "removeMessage" {
		return b.replayRemoval(a, r, x, msg)
	}
	if !x.Directory.Live(msg.Author) {
		return c.Denied
	}
	deadline, err := b.visible(a, x, msg)
	if err != nil {
		return err
	}
	switch cmd.Kind {
	case "sendMessage", "editMessage":
		err = b.replayUse(a, r, x, msg)
	case "messageAction":
		err = b.replayAction(a, r, x, msg)
	case "messageReceipt":
		if audience.recipient != msg.Author || !receiptAllowed(a, r, x, msg) {
			return c.Denied
		}
	default:
		return c.Invalid
	}
	if err != nil {
		return err
	}
	return b.terminal(deadline)
}

// CheckReplay adds resource checks to the existing signed replay authority.
// The outer SQLAtom and its final actor check are still mandatory.
func (v *SQLBase) CheckReplay(ctx context.Context, tx *sql.Tx, a c.Actor, r c.Receipt) error {
	cmd := r.Command
	event := map[string]string{"sendMessage": "message.created", "messageAction": "message.changed", "editMessage": "message.edited",
		"removeMessage": "message.removed", "messageReceipt": "read.changed", "reserveSpace": "quota.reserved",
		"retentionPolicy": "retention.changed", "alertSettings": "settings.changed", "setFlags": "inbox.changed", "saveDraft": "draft.changed"}[cmd.Kind]
	if event == "" {
		return nil
	}
	if cmd.Actor != a.Key() || cmd.ID == "" || cmd.Resource == "" || !roomIndexPattern.MatchString(cmd.ContentBinding) ||
		r.Subject == "" || r.EventID == "" || r.Revision == 0 || r.Revision > roomLimit || r.Seq > roomLimit || r.At.IsZero() ||
		r.At.After(a.At) || !r.At.Equal(r.At.UTC().Truncate(time.Microsecond)) {
		return c.Denied
	}
	b, err := v.transaction(ctx, tx)
	if err != nil {
		return err
	}
	if err = b.begin(a, "replay"); err != nil {
		return err
	}
	audience, err := b.audience(r, event)
	if err != nil {
		return err
	}
	switch cmd.Kind {
	case "reserveSpace":
		hold, e := b.ReadHold(a, r.Subject)
		if e != nil {
			return e
		}
		if hold.Object != cmd.Resource || !validBaseReservation(a, cmd, hold.Kind, hold.Bytes) {
			return c.Denied
		}
		return b.terminal(hold.Until)
	case "alertSettings":
		prefs, e := v.settings(ctx, tx, a.Key())
		if e != nil {
			return e
		}
		if cmd.Resource != "alertSettings" || r.Subject != cmd.Resource || prefs.Value.Revision != r.Revision {
			return c.Stale
		}
		if prefs.Room != "" {
			if _, err = b.Room(a, prefs.Room); err != nil {
				return err
			}
		}
	case "retentionPolicy", "setFlags", "saveDraft":
		if r.Subject != cmd.Resource || audience.room != cmd.Resource {
			return c.Denied
		}
		x, e := b.content(a, cmd.Resource, "")
		if e != nil {
			return e
		}
		switch cmd.Kind {
		case "retentionPolicy":
			if !baseTimer(a, x) || x.Policy.Version != r.Revision || x.Policy.EffectiveAfter != r.Seq {
				return c.Stale
			}
		case "setFlags":
			flags, e := v.ReadFlags(ctx, tx, a, cmd.Resource)
			if e != nil {
				return e
			}
			if flags.Revision != r.Revision || flags.ReadThrough != r.Seq {
				return c.Stale
			}
		case "saveDraft":
			draft, e := (sy.DraftRows{Ctx: ctx, Tx: tx}).Draft(a, cmd.Resource)
			if e != nil {
				return e
			}
			if draft.Owner != a.Key() || draft.Room != cmd.Resource || draft.Revision != r.Revision || r.Seq != 0 {
				return c.Stale
			}
		}
	default:
		return b.replayMessage(a, r, audience)
	}
	return b.terminal()
}
