package m3flow

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"reflect"
	"strconv"
	"strings"
	"time"

	c "ultratel.local/chat/internal/chatcore"
	m "ultratel.local/chat/internal/messages"
	r "ultratel.local/chat/internal/retention"
)

var _ BaseDomain = (*baseTx)(nil)

func (v *SQLBase) Open(ctx context.Context, tx *sql.Tx) (BaseDomain, error) {
	b, err := v.transaction(ctx, tx)
	if err != nil {
		return nil, err
	}
	return b, nil
}

func (b *baseTx) CheckChange(a c.Actor, old, next m.Message, op string) error {
	if err := b.begin(a, "change"); err != nil {
		return err
	}
	if old.ID == "" || old.Version == 0 || old.Version >= roomLimit || next.Version != old.Version+1 ||
		next.ID != old.ID || next.Room != old.Room || next.Seq != old.Seq || next.Expired {
		return c.Stale
	}
	current, err := b.rows().Load(old.Room, old.ID)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(current, old) {
		return c.Stale
	}
	x, err := b.content(a, old.Room, "")
	if err != nil {
		return err
	}
	if !old.Live(a, x.Room) || old.Seq > x.Through || old.Sent.After(a.At) ||
		!old.Body.Bound(old.Author, old.Room, "message") || old.Policy == 0 || old.Policy > x.Policy.Version ||
		old.ContentSince == 0 || old.ContentSince > old.Version {
		return c.Denied
	}
	if op == "remove" {
		return b.removal(a, x, current, next)
	}
	b.operation = "done"
	if !next.Live(a, x.Room) || !x.Directory.Live(old.Author) {
		return c.Denied
	}
	if op == "change" && old.Body != next.Body {
		return b.edit(a, old, next)
	}
	deadline, err := b.visible(a, x, old)
	if err != nil {
		return err
	}
	switch op {
	case "receipt":
		want, e := m.Acknowledge(a, x.Directory, x.Room, old, old.Version, next.Receipts[a.Key()], false)
		if e != nil || !reflect.DeepEqual(want, next) {
			return c.Denied
		}
		return b.terminal(deadline)
	case "change":
		return b.action(a, x, old, next, deadline)
	}
	return c.Invalid
}

func (b *baseTx) edit(a c.Actor, old, next m.Message) error {
	proof, err := b.material(a, old.Room, "editMessage", next.Body)
	if err != nil {
		return err
	}
	if proof.Command.Resource != old.ID {
		return c.Denied
	}
	x, err := b.content(a, old.Room, proof.Class)
	if err != nil {
		return err
	}
	source, deadline, err := b.authorizeMaterial(a, x, proof)
	if err != nil {
		return err
	}
	if source == nil || !reflect.DeepEqual(*source, old) {
		return c.Stale
	}
	want, err := m.Edit(a, x.Directory, x.Room, old, old.Version, next.Body)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(want, next) {
		return c.Denied
	}
	return b.spend(a, proof, want, "", deadline)
}

// Use the actual wire decoder to avoid accepting an alternative JSON
// encoding, field set or action. More than one authorized request can
// produce identical next bytes, e.g. clearing a reaction by toggling it.
func baseActionBinding(old m.Message, action, value, scope string) (string, error) {
	fields := map[string]any{"chat": old.Room, "revision": old.Version, "action": action}
	if action == "react" {
		fields["emoji"] = value
	} else {
		fields["visibility"] = scope
	}
	raw, err := json.Marshal(fields)
	if err != nil {
		return "", c.Invalid
	}
	f, err := parseFields(raw)
	if err != nil {
		return "", c.Invalid
	}
	_, _, canonical, err := f.decode("messageAction", old.ID, "")
	if err != nil {
		return "", c.Invalid
	}
	hash := sha256.Sum256(canonical)
	return hex.EncodeToString(hash[:]), nil
}

func (b *baseTx) action(a c.Actor, x RoomContent, old, next m.Message, until time.Time) error {
	var allowed []string
	k := a.Key()
	add := func(action, value, visibility string) {
		room := x.Room
		if action == "react" {
			room = baseGroupRoom(x, a, "emoji")
			if x.Route != nil && (x.Route.Frozen || old.Seq <= x.Route.Seq) {
				return
			}
		} else if room.Kind == c.Group && !x.Group.Can(k, "pin", c.Key{}, a.At) {
			return
		}
		if visibility == "all" && x.Route != nil && (x.Route.Frozen || old.Seq <= x.Route.Seq) {
			return
		}
		out, e := m.Interact(a, x.Directory, room, old, old.Version, action, value, visibility)
		if e != nil || !reflect.DeepEqual(out, next) {
			return
		}
		digest, e := baseActionBinding(old, action, value, visibility)
		if e == nil {
			allowed = append(allowed, digest)
		}
	}
	value := next.Reactions[k]
	add("react", value, "")
	if value == "" && old.Reactions[k] != "" {
		add("react", old.Reactions[k], "")
	}
	for _, visibility := range []string{"self", "all"} {
		add("pin", "", visibility)
		add("unpin", "", visibility)
	}
	if len(allowed) == 0 {
		return c.Denied
	}
	return b.permitChange(a, x, old, until, "", allowed)
}

// CheckChange sees the original actor and row before SQLAtom.Record.
// For a deletion, commit the exact independent fanout from chatflow.Remove.
// Actor IDs exclude ':' and ',' and orderedRoomKeys uses byte ordering.
func removalAudience(x RoomContent, a c.Actor, seq uint64, visibility string) ([]byte, error) {
	if visibility != "self" && visibility != "all" {
		return nil, c.Invalid
	}
	var recipients []string
	var actor bool
	for _, k := range orderedRoomKeys(x.Room.Members) {
		if visibility == "self" && k != a.Key() || !x.Directory.Live(k) || !x.Room.CanSee(k, seq) {
			continue
		}
		if !roomKeyValid(k) {
			return nil, c.Denied
		}
		recipients = append(recipients, k.ID+":"+strconv.FormatUint(k.Generation, 10))
		actor = actor || k == a.Key()
	}
	if !actor {
		return nil, c.Denied
	}
	sum := sha256.Sum256([]byte(strings.Join(recipients, ",")))
	return sum[:], nil
}

func (b *baseTx) permitChange(a c.Actor, x RoomContent, old m.Message, until time.Time, visibility string, allowed []string) error {
	bindings, err := json.Marshal(allowed)
	if err != nil {
		return c.Unavailable
	}
	scope, err := mutationScope(b.service.rooms.Environment, a.Ticket)
	if err != nil {
		return err
	}
	var bound, audience any
	if !until.IsZero() {
		bound = until.UTC().Truncate(time.Microsecond)
	}
	if visibility != "" {
		audience, err = removalAudience(x, a, old.Seq, visibility)
		if err != nil {
			return err
		}
	}
	t := a.Ticket
	session := sha256.Sum256([]byte(t.Session))
	const insert = `INSERT INTO authority.message_permission(environment,room,message_id,revision,owner_id,generation,
 scope_hash,accepted_at,until_at,allowed,visibility,audience,seq,room_revision,device_id,device_epoch,pin_epoch,
 device_revision,issued_epoch,session_hash)
 SELECT d.environment,$2,$3,$4,d.account_id,d.generation,$7,$8,LEAST(d.valid_until,$9::timestamptz),$10::jsonb,
 $11,$12,$13,$14,d.device_id,d.device_epoch,d.pin_epoch,d.revision,d.issued_epoch,sha256(d.session_digest)
 FROM authority.device d WHERE d.environment=$1 AND d.account_id=$5 AND d.generation=$6 AND d.device_id=$15
 AND d.device_epoch=$16 AND d.pin_epoch=$17 AND d.session_digest=$18 AND d.revision=$19
 AND d.unlocked AND NOT d.remote_locked AND NOT d.revoked AND d.valid_until>clock_timestamp()`
	if err = roomExec(b.ctx, b.tx, insert, b.service.rooms.Environment, old.Room, old.ID, old.Version+1, a.Key().ID, a.Key().Generation,
		scope, a.At.UTC(), bound, string(bindings), visibility, audience, old.Seq, x.Room.Version, t.Scope.Device,
		t.Epoch, t.Scope.PinEpoch, session[:], a.Registry.Machines[t.Scope.Device].Revision); err != nil {
		return err
	}
	return b.terminal(until)
}

// Revoking access cannot require minting a new read grant. Check the
// canonical logical binding and reject ambiguous media before redaction.
func (b *baseTx) removal(a c.Actor, x RoomContent, old, next m.Message) error {
	visibility := "self"
	if next.Removed {
		visibility = "all"
		if x.Route != nil && (x.Route.Frozen || old.Seq <= x.Route.Seq) {
			return c.Denied
		}
	}
	want, plan, err := r.ExpireContent(a, x.Room, old, old.Version, visibility)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(want, next) {
		return c.Denied
	}
	media := old.Kind == "image" || old.Kind == "video" || old.Kind == "file" || old.Kind == "voice"
	if media && (old.Media.Grant == "" || old.Media.Object == "") || !media && old.Media != (m.Reference{}) {
		return c.Denied
	}
	var total, exact int
	err = b.tx.QueryRowContext(b.ctx, `SELECT count(*),count(*) FILTER (WHERE message_id=$2 AND seq=$3 AND ref=$4 AND object_id=$5)
 FROM m2.object_refs WHERE room=$1 AND (message_id=$2 OR seq=$3 OR ref=$4)`, old.Room, old.ID, old.Seq,
		old.Media.Grant, old.Media.Object).Scan(&total, &exact)
	if err != nil {
		return c.Unavailable
	}
	if total != exact || media && total != 1 || !media && total != 0 {
		return c.Denied
	}
	binding, err := baseActionBinding(old, "remove", "", visibility)
	if err != nil {
		return err
	}
	if err = b.permitChange(a, x, old, old.Expires, visibility, []string{binding}); err != nil {
		return err
	}
	b.tombstone, b.cleanup, b.operation, b.roomVersion = want, plan, "cleanup", x.Room.Version
	return nil
}

type cleanupWork struct {
	Plan     r.Clean
	Actor    c.Key
	Scope    [32]byte
	Accepted time.Time
	Binding  string
	State    [32]byte
}

func (b *baseTx) StageCleanup(a c.Actor, clean r.Clean) error {
	if err := b.take(a, "cleanup"); err != nil {
		return err
	}
	if !reflect.DeepEqual(clean, b.cleanup) {
		return c.Stale
	}
	t := b.cleanup.Marker
	x, err := b.content(a, t.Room, "")
	if err != nil {
		return err
	}
	msg, err := b.rows().Load(t.Room, t.ID)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(msg, b.tombstone) || msg.Version != t.Revision || msg.Seq != t.Through || x.Room.Version != b.roomVersion || !msg.Access(a, x.Room) ||
		(t.Scope == "self" && (!msg.Hidden[a.Key()] || msg.Removed || t.Viewer != a.Key() || msg.Media.Grant != clean.Reference)) ||
		(t.Scope == "all" && (!msg.Removed || t.Viewer != (c.Key{}) || msg.Body != (c.Sealed{}) || msg.Media != (m.Reference{}))) {
		return c.Stale
	}
	scope, err := mutationScope(b.service.rooms.Environment, a.Ticket)
	if err != nil {
		return err
	}
	binding, err := baseActionBinding(m.Message{Room: t.Room, ID: t.ID, Version: t.Revision - 1}, "remove", "", t.Scope)
	if err != nil {
		return err
	}
	// Pin exactly the canonical transition just reloaded, before invoking
	// the protector. The deferred check rejects later row substitution.
	var image []byte
	if b.tx.QueryRowContext(b.ctx, `SELECT sha256(encoded) FROM m2.message_rows
 WHERE room=$1 AND id=$2 AND revision=$3 AND seq=$4 AND xmin=pg_current_xact_id()::xid`,
		t.Room, t.ID, t.Revision, t.Through).Scan(&image) != nil || len(image) != 32 || !b.service.active(b.ctx) {
		return c.Stale
	}
	work := cleanupWork{b.cleanup, a.Key(), [32]byte(scope), a.At.UTC(), binding, [32]byte(image)}
	sealed, err := b.service.vault.protect(b.ctx, b.service.aad("cleanup", []any{t.Room, t.ID, t.Revision, scope}), work)
	if err != nil {
		return err
	}
	if err = roomExec(b.ctx, b.tx, `INSERT INTO authority.message_cleanup(environment,room,message_id,revision,seq,owner_id,
 generation,scope_hash,visibility,sealed,created_at,binding,state_hash) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)`, b.service.rooms.Environment,
		t.Room, t.ID, t.Revision, t.Through, a.Key().ID, a.Key().Generation, scope, t.Scope, sealed, a.At.UTC(), binding, image); err != nil {
		return err
	}
	// Revoke only pending edits or excerpts referencing this source and
	// scope. Independent forwards and already published copies are untouched.
	const revoke = `WITH retired AS (
 UPDATE authority.message_material SET revoked=true,sealed=NULL WHERE environment=$1 AND room=$2
 AND related_id=$3 AND accepted_at IS NULL AND NOT revoked AND ($4='all' OR (owner_id=$5 AND generation=$6))
 RETURNING ref,quote_ref,owner_id,generation,scope_hash)
 UPDATE m2.reference_leases l SET revoked=true FROM retired d
 WHERE l.room=$2 AND l.owner_id=d.owner_id AND l.generation=d.generation AND l.scope_hash=d.scope_hash
 AND ((l.ref=d.ref AND l.purpose='message') OR (l.ref=d.quote_ref AND l.purpose='quote')) AND NOT l.revoked`
	if _, err = b.tx.ExecContext(b.ctx, revoke, b.service.rooms.Environment, t.Room, t.ID, t.Scope, a.Key().ID, a.Key().Generation); err != nil {
		return c.Unavailable
	}
	// MessageUnit subsequently retires object references and releases charges
	// once. Project and SQL history suppress hidden and deleted sources now.
	return b.terminal(msg.Expires)
}
