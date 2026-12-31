package m3flow

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"strings"
	"time"
	"unicode/utf8"

	c "ultratel.local/chat/internal/chatcore"
	flow "ultratel.local/chat/internal/chatflow"
	d "ultratel.local/chat/internal/devices"
	m "ultratel.local/chat/internal/messages"
)

// No bearer, raw ticket, plaintext, quote excerpt or media URL is stored.
// Source and Request contain only references and their authoritative bindings.
type baseMaterial struct {
	// Private copy of the locked issuance digest, never caller supplied.
	issuance                 [32]byte
	Command                  c.Command
	Request                  flow.Request
	Scope                    [32]byte
	Class                    string
	Source                   c.Sealed
	SourceHash               [32]byte
	SourceVersion, SourceSeq uint64
	// Sealed at issuance before the sequence reservation, including a zero head.
	SendHead, SendSeq, SendPolicy uint64
	Until, BodyUntil, QuoteUntil  time.Time
}

type baseUse struct {
	Command                c.Command
	Scope                  [32]byte
	Room, ID, Event, Class string
	Seq, Revision          uint64
	Accepted               time.Time
	Content                [32]byte
}

// Bind immutable content separately from later acknowledgements, reactions,
// pins and per-viewer hides. The digest never replaces the sealed issuer row.
func baseContent(msg m.Message) ([32]byte, error) {
	raw, err := json.Marshal([]any{msg.Room, msg.ID, msg.ClientID, msg.Kind, msg.Author, msg.Seq, msg.Policy, msg.ContentSince,
		msg.Sent.UTC(), msg.Edited.UTC(), msg.Expires.UTC(), msg.Body, msg.Media, msg.Quote, msg.Attribution})
	defer clear(raw)
	if err != nil {
		return [32]byte{}, c.Invalid
	}
	return sha256.Sum256(raw), nil
}

func (x baseMaterial) related() string {
	if x.Command.Kind == "editMessage" {
		return x.Command.Resource
	}
	return x.Request.Input.Quote.Source
}

func (b *baseTx) lease(a c.Actor, room, purpose, ref string) (ReferenceLease, error) {
	if !privateHeaderValid(ref, 512) {
		return ReferenceLease{}, c.Invalid
	}
	lease, err := LockSQLReference(b.ctx, b.tx, a, room, purpose, ref)
	if err != nil {
		return ReferenceLease{}, err
	}
	if lease.Ticket != a.Ticket || lease.Envelope.Version > roomLimit || !lease.Envelope.Bound(a.Key(), room, purpose) ||
		lease.Envelope.Ref != ref || lease.Revoked || !lease.Until.After(lease.CheckedAt) {
		return ReferenceLease{}, c.Denied
	}
	lease.Until = lease.Until.UTC()
	return lease, nil
}

// Only an independent protected classifier which has checked the exact
// encrypted payload and excerpt may stage a claim. It must have issued
// the message and optional quote leases in this same primary transaction.
func (v *SQLBase) StageSend(ctx context.Context, tx *sql.Tx, t d.Ticket, key string, raw []byte, class string) error {
	return v.stage(ctx, tx, t, key, "sendMessage", "sendMessage", raw, class)
}

func (v *SQLBase) StageEdit(ctx context.Context, tx *sql.Tx, t d.Ticket, key, id string, raw []byte, class string) error {
	if !privateRouteID.MatchString(id) {
		return c.Invalid
	}
	return v.stage(ctx, tx, t, key, "editMessage", id, raw, class)
}

func (v *SQLBase) stage(ctx context.Context, tx *sql.Tx, t d.Ticket, key, kind, resource string, raw []byte, class string) error {
	b, err := v.transaction(ctx, tx)
	if err != nil {
		return err
	}
	if key == "" || len(key) > 512 || !utf8.ValidString(key) || strings.ContainsAny(key, "\x00\uFFFD") ||
		len(raw) == 0 || len(raw) > 1<<20 {
		return c.Invalid
	}
	fields, err := parseFields(bytes.Clone(raw))
	if err != nil {
		return c.Invalid
	}
	input, values, canonical, err := fields.decode(kind, resource, key)
	if err != nil {
		return c.Invalid
	}
	digest := sha256.Sum256(canonical)
	scope, err := readScopeHash(t)
	if err != nil {
		return err
	}
	if _, err = v.rooms.control(ctx, tx); err != nil {
		return err
	}
	a, err := v.rooms.Current(ctx, tx, t)
	if err != nil || a.Ticket != t || !validSession(a) {
		return c.Denied
	}
	if err = b.begin(a, "issue"); err != nil {
		return err
	}
	if kind == "sendMessage" {
		if !copyClass(input.Input.Kind, class) {
			return c.Invalid
		}
		resource = input.Room
	} else {
		if !copyClass("text", class) {
			return c.Invalid
		}
		input.Room = values.Chat
		input.Input.Body.Ref = values.Envelope
	}
	x, err := b.content(a, input.Room, class)
	if err != nil {
		return err
	}
	body, err := b.lease(a, input.Room, "message", input.Input.Body.Ref)
	if err != nil {
		return err
	}
	input.Input.Body = body.Envelope
	claim := baseMaterial{Command: c.Command{Actor: a.Key(), ID: key, Kind: kind, Resource: resource, ContentBinding: hex.EncodeToString(digest[:])},
		Request: input, Class: class, Scope: [32]byte(scope), BodyUntil: body.Until, Until: body.Until}
	if kind == "editMessage" {
		old, err := b.rows().Load(input.Room, resource)
		if err != nil {
			return err
		}
		if old.Version != values.Revision || old.Version >= roomLimit {
			return c.Stale
		}
		claim.Request.Input.Kind, claim.Request.Input.RoomVersion = old.Kind, x.Room.Version
		claim.Source, claim.SourceVersion, claim.SourceSeq = old.Body, old.Version, old.Seq
		claim.SourceHash, err = baseContent(old)
		if err != nil {
			return err
		}
	} else if quote := input.Input.Quote; quote.Source != "" {
		source, err := b.rows().Load(input.Room, quote.Source)
		if err != nil {
			return err
		}
		excerpt, err := b.lease(a, input.Room, "quote", quote.Excerpt.Ref)
		if err != nil {
			return err
		}
		claim.Request.Input.Quote.Excerpt = excerpt.Envelope
		claim.QuoteUntil = excerpt.Until
		claim.Until = earlierObjectTime(claim.Until, claim.QuoteUntil)
		claim.Source, claim.SourceVersion, claim.SourceSeq = source.Body, source.Version, source.Seq
		claim.SourceHash, err = baseContent(source)
		if err != nil {
			return err
		}
	}
	if kind == "sendMessage" {
		if x.Through >= roomLimit || x.Policy.Version == 0 {
			return c.Stale
		}
		claim.SendHead, claim.SendSeq, claim.SendPolicy = x.Through, x.Through+1, x.Policy.Version
	}
	_, end, err := b.authorizeMaterial(a, x, claim)
	if err != nil {
		return err
	}
	claim.Until = earlierObjectTime(claim.Until, end).UTC().Truncate(time.Microsecond)
	sealed, err := v.vault.protect(ctx, v.aad("issue", []any{scope, body.Envelope.Ref}), claim)
	if err != nil {
		return err
	}
	const create = `INSERT INTO authority.message_material
 (ref,quote_ref,environment,room,owner_id,generation,scope_hash,operation_id,kind,binding,related_id,until_at,sealed)
 SELECT $1,NULLIF($2,''),$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13
 WHERE $12::timestamptz>clock_timestamp() AND NOT EXISTS (
 SELECT FROM m2.operations WHERE owner_id=$5 AND generation=$6 AND operation_id=$8)
 AND EXISTS (SELECT FROM m2.reference_leases l WHERE l.xmin=pg_current_xact_id()::xid
  AND l.ref=$1 AND l.purpose='message' AND l.room=$4 AND l.owner_id=$5 AND l.generation=$6
  AND l.scope_hash=$7 AND l.ref_version=$14 AND NOT l.revoked AND l.until_at=$15)
 AND ($2='' OR EXISTS (SELECT FROM m2.reference_leases q WHERE q.xmin=pg_current_xact_id()::xid
  AND q.ref=$2 AND q.purpose='quote' AND q.room=$4 AND q.owner_id=$5 AND q.generation=$6
  AND q.scope_hash=$7 AND q.ref_version=$16 AND NOT q.revoked AND q.until_at=$17))`
	if err = roomExec(ctx, tx, create, body.Envelope.Ref, claim.Request.Input.Quote.Excerpt.Ref, v.rooms.Environment, input.Room,
		a.Key().ID, a.Key().Generation, scope, key, kind, claim.Command.ContentBinding, claim.related(), claim.Until, sealed,
		body.Envelope.Version, claim.BodyUntil, claim.Request.Input.Quote.Excerpt.Version, claim.QuoteUntil); err != nil {
		return err
	}
	return b.terminal(claim.Until)
}

// Lock the protected row and both independent leases again on each use.
// The scope commitment includes device, generation, PIN and session epochs.
func (b *baseTx) material(a c.Actor, room, kind string, body c.Sealed) (baseMaterial, error) {
	var none, out baseMaterial
	scope, err := readScopeHash(a.Ticket)
	if err != nil {
		return none, err
	}
	lease, err := b.lease(a, room, "message", body.Ref)
	if err != nil {
		return none, err
	}
	if lease.Envelope != body {
		return none, c.Denied
	}
	var sealed []byte
	var key, binding, related, quote string
	var until time.Time
	const lock = `SELECT sealed,operation_id,binding,related_id,COALESCE(quote_ref,''),until_at FROM authority.message_material
 WHERE ref=$1 AND environment=$2 AND owner_id=$3 AND generation=$4 AND scope_hash=$5 AND kind=$6 AND room=$7
 AND accepted_at IS NULL AND NOT revoked AND until_at>clock_timestamp() FOR UPDATE`
	err = b.tx.QueryRowContext(b.ctx, lock, body.Ref, b.service.rooms.Environment, a.Key().ID, a.Key().Generation, scope, kind, room).
		Scan(&sealed, &key, &binding, &related, &quote, &until)
	if err == sql.ErrNoRows {
		return none, c.Denied
	}
	if err != nil {
		return none, c.Unavailable
	}
	if err = b.service.vault.reveal(b.ctx, b.service.aad("issue", []any{scope, body.Ref}), sealed, &out); err != nil {
		return none, err
	}
	out.issuance = sha256.Sum256(sealed)
	cmd := out.Command
	if cmd.Actor != a.Key() || cmd.ID != key || cmd.ContentBinding != binding || cmd.Kind != kind ||
		out.Request.Room != room || out.Request.Input.Body != body || out.Scope != [32]byte(scope) || out.related() != related ||
		out.Request.Input.Quote.Excerpt.Ref != quote || !out.BodyUntil.Equal(lease.Until) || !out.Until.Equal(until) ||
		out.Until.After(out.BodyUntil) || !out.Until.After(lease.CheckedAt) {
		return none, c.Denied
	}
	if quote != "" {
		q, err := b.lease(a, room, "quote", quote)
		if err != nil {
			return none, err
		}
		if q.Envelope != out.Request.Input.Quote.Excerpt || !q.Until.Equal(out.QuoteUntil) || out.Until.After(q.Until) {
			return none, c.Denied
		}
	} else if !out.QuoteUntil.IsZero() {
		return none, c.Denied
	}
	if err = b.terminal(out.Until); err != nil {
		return none, err
	}
	return out, nil
}

func (b *baseTx) spend(a c.Actor, x baseMaterial, msg m.Message, event string, deadline time.Time) error {
	in, cmd := x.Request, x.Command
	if msg.Room != in.Room || msg.Author != a.Key() || msg.Body != in.Input.Body || msg.ID == "" ||
		msg.Seq == 0 || msg.Version == 0 || (cmd.Kind == "sendMessage") != (event != "") ||
		cmd.Kind == "sendMessage" && (x.SendHead != b.head || x.SendSeq != msg.Seq || b.allocation.Seq != x.SendSeq ||
			x.SendPolicy != b.policy.Version || x.SendHead >= roomLimit || x.SendHead+1 != x.SendSeq) {
		return c.Denied
	}
	scope, err := readScopeHash(a.Ticket)
	if err != nil || x.Scope != [32]byte(scope) {
		return c.Denied
	}
	if x.Class == "link" && msg.Kind == "text" {
		// The verified next revision and this exact link index become visible
		// together, after the outer MessageRows insert/update succeeds.
		if err = b.service.objects.save(b.ctx, b.tx, a, "link", linkHandle(msg), "", time.Time{}, msg.Body); err != nil {
			return err
		}
	}
	content, err := baseContent(msg)
	if err != nil {
		return err
	}
	use := baseUse{cmd, x.Scope, msg.Room, msg.ID, event, x.Class, msg.Seq, msg.Version, a.At.UTC(), content}
	sealed, err := b.service.vault.protect(b.ctx, b.service.aad("use", []any{scope, cmd, x.issuance[:]}), use)
	if err != nil {
		return err
	}
	end := earlierObjectTime(earlierObjectTime(x.Until, msg.Expires), deadline).UTC().Truncate(time.Microsecond)
	const consume = `UPDATE authority.message_material SET use_sealed=$1,accepted_at=$2,message_id=$3,seq=$4,revision=$5,send_event=NULLIF($6,''),commit_before=$17
 WHERE environment=$7 AND ref=$8 AND scope_hash=$9 AND owner_id=$10 AND generation=$11 AND operation_id=$12
 AND binding=$13 AND kind=$14 AND room=$15 AND until_at=$16 AND accepted_at IS NULL AND NOT revoked AND until_at>clock_timestamp()
 AND use_sealed IS NULL AND sha256(sealed)=$18`
	if err = roomExec(b.ctx, b.tx, consume, sealed, a.At.UTC(), msg.ID, msg.Seq, msg.Version, event, b.service.rooms.Environment, msg.Body.Ref, scope,
		a.Key().ID, a.Key().Generation, cmd.ID, cmd.ContentBinding, cmd.Kind, msg.Room, x.Until, end, x.issuance[:]); err != nil {
		return err
	}
	revoke := func(body c.Sealed, until time.Time) error {
		return roomExec(b.ctx, b.tx, `UPDATE m2.reference_leases SET revoked=true
 WHERE ref=$1 AND purpose=$2 AND room=$3 AND owner_id=$4 AND generation=$5 AND ref_version=$6
 AND scope_hash=$7 AND until_at=$8 AND NOT revoked AND until_at>clock_timestamp()`,
			body.Ref, body.Purpose, msg.Room, a.Key().ID, a.Key().Generation, body.Version, scope, until)
	}
	if err = revoke(msg.Body, x.BodyUntil); err != nil {
		return err
	}
	if !x.QuoteUntil.IsZero() {
		if err = revoke(in.Input.Quote.Excerpt, x.QuoteUntil); err != nil {
			return err
		}
	}
	return b.terminal(end)
}
