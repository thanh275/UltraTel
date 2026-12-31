package m3flow

import (
	"context"
	"database/sql"
	"reflect"
	"sync/atomic"
	"time"

	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
	"ultratel.local/chat/internal/media"
	"ultratel.local/chat/internal/messages"
	"ultratel.local/chat/internal/quota"
	s "ultratel.local/chat/internal/storage"
)

// The protected issuer has checked the encrypted message key against this
// exact physical object and destination epoch. Its dedicated reference
// lease cannot be used by ordinary text or copy operations.
type attachmentProof struct {
	Hold                                                      quota.Hold
	Command                                                   c.Command
	Input                                                     Publication
	Envelope                                                  c.Sealed
	Object                                                    s.Object
	LeaseUntil                                                time.Time
	Origin                                                    string
	SourceID                                                  string
	SourceBody                                                c.Sealed
	SourceVersion, SourceSeq, OriginVersion, ReferenceVersion uint64
	FinishedEvent                                             string
}

func (v *SQLObjects) envelope(ctx context.Context, tx *sql.Tx, a c.Actor, p Publication) (c.Sealed, time.Time, error) {
	var version uint64
	var until time.Time
	scope, err := readScopeHash(a.Ticket)
	if err != nil {
		return c.Sealed{}, time.Time{}, err
	}
	const query = `SELECT ref_version,until_at FROM m2.reference_leases WHERE ref=$1 AND owner_id=$2 AND generation=$3
 AND room=$4 AND purpose='attachment_message' AND scope_hash=$5 AND NOT revoked AND until_at>clock_timestamp() FOR UPDATE`
	if tx.QueryRowContext(ctx, query, p.Envelope, a.Key().ID, a.Key().Generation, p.Room, scope).Scan(&version, &until) != nil ||
		version == 0 || version > roomLimit || !until.After(a.At) {
		return c.Sealed{}, time.Time{}, c.Denied
	}
	return c.Sealed{Ref: p.Envelope, Room: p.Room, Author: a.Key(), Version: version, Purpose: "message"}, until.UTC(), nil
}

func (v *SQLObjects) attachment(ctx context.Context, tx *sql.Tx, a c.Actor, cmd c.Command, p Publication, origin string) (attachmentProof, media.Context, time.Time, error) {
	fail := func(err error) (attachmentProof, media.Context, time.Time, error) {
		return attachmentProof{}, media.Context{}, time.Time{}, err
	}
	want, err := p.Command(a.Ticket, cmd.ID)
	if err != nil || cmd != want || (p.Source == "") != (origin == "") {
		return fail(c.Invalid)
	}
	st, err := v.balance(ctx, tx, a, p.Reservation)
	if err != nil {
		return fail(err)
	}
	body, until, err := v.envelope(ctx, tx, a, p)
	if err != nil {
		return fail(err)
	}
	read, err := v.reads.Lock(ctx, tx, a, p.Room, p.Object)
	if err != nil || read.Room.Version != p.Version || read.Room.ID != p.Room || read.Zone != v.reads.Zone {
		return fail(c.Denied)
	}
	o := read.Object
	if o.ID != p.Object || o.Zone != v.reads.Zone || !o.Ready || o.Fenced || o.Deleted || o.Version == "" || o.Kind != st.Hold.Kind ||
		o.Plain != st.Hold.Bytes || o.ID != st.Hold.Object || !o.Owner.Valid() {
		return fail(c.Stale)
	}
	st.Object, st.Album, st.KeyBound = o, p.Album, true
	if err = v.destination(ctx, tx, a, &st, p.Room); err != nil {
		return fail(err)
	}
	if st.Room.Version != p.Version || st.Room.Kind != read.Room.Kind {
		return fail(c.Stale)
	}
	proof := attachmentProof{Hold: st.Hold, Command: cmd, Input: p, Envelope: body, Object: o, LeaseUntil: until, Origin: origin}
	end := earlierObjectTime(until, st.Hold.Until)
	if p.Source == "" {
		u, err := v.upload(ctx, tx, a, o.ID)
		if err != nil || u.Finished == "" || u.Published != "" || u.Hold != st.Hold || u.RoomVersion != p.Version || o.Room != p.Room ||
			o.Owner != a.Key() || o.Hold != st.Hold.ID || !o.Expires.After(a.At) {
			return fail(c.Denied)
		}
		expected := u.Object
		expected.Ready, expected.Version = true, u.Manifest.Version
		if expected != o {
			return fail(c.Stale)
		}
		done, err := v.completion(ctx, tx, a, u.Finished)
		if err != nil || done.Object != o || done.Receipt.Command.Kind != "finishObject" || done.Receipt.Seq != u.Step {
			return fail(c.Stale)
		}
		proof.FinishedEvent, st.Unclaimed = u.Finished, true
		end = earlierObjectTime(end, o.Expires)
	} else {
		row, domain, grant, err := v.reads.ResolveRead(ctx, tx, a, origin, p.Source)
		if err != nil || domain.Object != o || row.Message.Kind != o.Kind || row.Message.Body.Ref == p.Envelope ||
			!row.Message.Body.Bound(row.Message.Author, origin, "message") {
			return fail(c.Denied)
		}
		permit, err := Read(a, row, domain, grant, 5*time.Minute)
		if err != nil {
			return fail(err)
		}
		end = earlierObjectTime(end, permit.Until)
		st.Source = &media.Source{Room: domain.Room, Message: row.Message, Reference: row.Reference, Version: row.Message.Version, Grant: grant}
		proof.SourceID, proof.SourceBody, proof.SourceVersion, proof.SourceSeq = row.Message.ID, row.Message.Body, row.Message.Version, row.Message.Seq
		proof.OriginVersion, proof.ReferenceVersion = domain.Room.Version, row.Reference.Version
	}
	return proof, st, end.UTC().Truncate(time.Microsecond), nil
}

// StagePublication is called only by the independent content issuer
// after it creates the attachment_message lease in this same transaction.
// The source room is obtained from that issuer, never from a client hint.
func (v *SQLObjects) StagePublication(ctx context.Context, tx *sql.Tx, a c.Actor, key string, p Publication, origin string) error {
	fresh, err := v.check(ctx, tx, a)
	if err != nil {
		return err
	}
	cmd, err := p.Command(a.Ticket, key)
	if err != nil {
		return err
	}
	proof, _, end, err := v.attachment(ctx, tx, fresh, cmd, p, origin)
	if err != nil {
		return err
	}
	if err = v.save(ctx, tx, fresh, "publication", p.Envelope, "", end, proof); err != nil {
		return err
	}
	last, err := v.check(ctx, tx, fresh)
	if err != nil || !end.After(last.At) {
		return c.Denied
	}
	return nil
}

type attachmentTx struct {
	objectCall
	input    Publication
	actor    c.Actor
	proof    attachmentProof
	expected media.Commit
	event    string
	end      time.Time
}

func (v *SQLObjects) Publication(ctx context.Context, t devices.Ticket, cmd c.Command, p Publication) (OpenPublication, error) {
	want, err := p.Command(t, cmd.ID)
	if err != nil || cmd != want || !v.Current(ctx, t) {
		return nil, c.Denied
	}
	var used atomic.Bool
	return func(call context.Context, tx *sql.Tx, in Publication) (media.Tx, error) {
		if !used.CompareAndSwap(false, true) || tx == nil || p != in || !v.active(ctx) || !v.active(call) {
			return nil, c.Denied
		}
		return &attachmentTx{objectCall: objectCall{host: v, tx: tx, ctx: ctx, call: call, ticket: t, cmd: cmd}, input: p}, nil
	}, nil
}
func (x *attachmentTx) LoadMedia(a c.Actor, cmd c.Command) (media.Context, messages.Input, error) {
	fail := func(err error) (media.Context, messages.Input, error) { return media.Context{}, messages.Input{}, err }
	if !x.begin(a, cmd) {
		return fail(c.Denied)
	}
	v, p := x.host, x.input
	fresh, err := v.check(x.call, x.tx, a)
	if err != nil {
		return fail(err)
	}
	var issued attachmentProof
	end, err := v.load(x.call, x.tx, fresh, "publication", p.Envelope, "", &issued, true)
	if err != nil || issued.Command != cmd || issued.Input != p {
		return fail(c.Denied)
	}
	proof, st, nowEnd, err := v.attachment(x.call, x.tx, fresh, cmd, p, issued.Origin)
	if err != nil || proof != issued {
		return fail(c.Stale)
	}
	end = earlierObjectTime(end, nowEnd)
	seq, err := v.rooms.ReserveSequence(x.call, x.tx, p.Room, p.Version)
	if err != nil {
		return fail(err)
	}
	id, err := c.NewEventID()
	if err != nil || id == issued.SourceID {
		return fail(c.Unavailable)
	}
	ref, err := c.NewEventID()
	if err != nil || ref == id || ref == p.Source {
		return fail(c.Unavailable)
	}
	event, err := c.NewEventID()
	if err != nil || event == id || event == ref {
		return fail(c.Unavailable)
	}
	st.Ref, st.Event = ref, event
	st.Allocation = messages.Allocation{ID: id, Seq: seq, Policy: st.Chat.Version}
	in := messages.Input{ClientID: cmd.ID, Kind: st.Object.Kind, RoomVersion: p.Version, Body: proof.Envelope}
	if !p.matches(a, cmd, st, in) {
		return fail(c.Stale)
	}
	// Independently retain the expected settlement and allocation. The
	// outer publication unit stages message, reference and quota CAS.
	expected, err := media.CommitAttachment(a, st, in)
	if err != nil {
		return fail(err)
	}
	current, err := v.check(x.call, x.tx, fresh)
	if err != nil || !end.After(current.At) || expected.Message.Gone(current.At) || !x.live() {
		return fail(c.Denied)
	}
	a.Registry = a.Registry.Copy()
	x.actor, x.proof, x.expected, x.event, x.end = a, proof, expected, event, end
	x.state.Store(2)
	return st, in, nil
}

func (x *attachmentTx) WriteMedia(out media.Commit) error {
	if !x.state.CompareAndSwap(2, 3) || !x.live() || !reflect.DeepEqual(out, x.expected) {
		return c.Stale
	}
	v, ctx, tx, a, p := x.host, x.call, x.tx, x.actor, x.input
	msg, ref := out.Message, out.Reference
	current, err := v.check(ctx, tx, a)
	if err != nil || !x.end.After(current.At) || msg.Gone(current.At) {
		return c.Denied
	}
	// Refuse a missing quota fence. The runtime owns this mutation, including
	// the viewer-only denials and lease removals for evicted references.
	book, err := (quota.Ledger{Ctx: ctx, Tx: tx, Environment: v.rooms.Environment}).Lock(current)
	if err != nil || !quota.SameBook(book, x.expected.Book) {
		return c.Stale
	}
	if _, found := book.Holds[p.Reservation]; found {
		return c.Stale
	}
	for _, dropped := range x.expected.HideForOwner {
		// The ledger has removed this owner's charge. Its denial must remain
		// durable for every device of this generation, independent of the
		// grants belonging to other viewers of the same physical file.
		var denied bool
		if tx.QueryRowContext(ctx, `SELECT count(*)=1 AND bool_and(
 NOT EXISTS (SELECT FROM m2.object_grants g WHERE g.room=d.room AND g.ref=d.ref
 AND g.owner_id=d.owner_id AND g.generation=d.generation AND NOT g.revoked)
 AND NOT EXISTS (SELECT FROM m2.object_leases l WHERE l.room=d.room AND l.ref=d.ref
 AND l.owner_id=d.owner_id AND l.generation=d.generation))
 FROM m2.object_viewer_denials d WHERE d.owner_id=$1 AND d.generation=$2 AND d.ref=$3`,
			a.Key().ID, a.Key().Generation, dropped).Scan(&denied) != nil || !denied {
			return c.Stale
		}
	}
	var charge bool
	if tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM m2.quota_charges WHERE environment=$1
 AND owner_id=$2 AND generation=$3 AND ref_id=$4 AND object_id=$5 AND room_id=$6 AND message_id=$7 AND message_seq=$8)`,
		v.rooms.Environment, a.Key().ID, a.Key().Generation, ref.ID, p.Object, p.Room, msg.ID, msg.Seq).Scan(&charge) != nil || !charge {
		return c.Stale
	}
	scope, err := readScopeHash(a.Ticket)
	if err != nil {
		return err
	}
	if err = roomExec(ctx, tx, `UPDATE m2.reference_leases SET revoked=true WHERE ref=$1 AND owner_id=$2 AND generation=$3
 AND room=$4 AND purpose='attachment_message' AND scope_hash=$5 AND ref_version=$6 AND until_at=$7
 AND until_at>clock_timestamp() AND NOT revoked`,
		p.Envelope, a.Key().ID, a.Key().Generation, p.Room, scope, x.proof.Envelope.Version, x.proof.LeaseUntil); err != nil {
		return err
	}
	if p.Source == "" {
		if err = roomExec(ctx, tx, `UPDATE authority.object_upload SET published=$6
 WHERE environment=$1 AND zone=$2 AND object_id=$3 AND scope_hash=$4 AND finished=$5 AND published IS NULL`,
			v.rooms.Environment, v.reads.Zone, p.Object, scope, x.proof.FinishedEvent, x.event); err != nil {
			return err
		}
	}
	record := objectCompletion{Receipt: c.Receipt{Command: x.cmd, EventID: x.event, Subject: msg.ID, Seq: msg.Seq, Revision: 1, At: a.At.UTC()},
		Publication: p, Object: x.proof.Object, RoomVersion: p.Version, Reference: ref.ID, Deadline: msg.Expires.UTC()}
	if err = v.recordObject(ctx, tx, a, record); err != nil {
		return err
	}
	index := publicationIndex{record.Receipt, p, x.proof.Envelope, ref.ID, x.proof.Object, msg.Expires.UTC(), x.proof.LeaseUntil}
	body, err := v.protect(ctx, v.aad("publication_index", x.event, scope), index)
	if err != nil {
		return err
	}
	var expires any
	if !msg.Expires.IsZero() {
		expires = msg.Expires.UTC().Truncate(time.Microsecond)
	}
	if err = roomExec(ctx, tx, `INSERT INTO authority.object_publication
 (environment,zone,room,ref,message_id,item_seq,event_id,envelope,expires,sealed) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
		v.rooms.Environment, v.reads.Zone, p.Room, ref.ID, msg.ID, msg.Seq, x.event, p.Envelope, expires, body); err != nil {
		return err
	}
	// The caller's journal appends the durable per-viewer changes, quota
	// event and owner revocations. Never grant every device of a viewer.
	grantUntil := earlierObjectTime(a.At.Add(5*time.Minute), msg.Expires).UTC().Truncate(time.Microsecond)
	if err = v.reads.GrantRead(ctx, tx, current, p.Room, ref.ID, ref.Version, p.Version, grantUntil); err != nil {
		return err
	}
	final, err := v.check(ctx, tx, current)
	if err != nil || !x.end.After(final.At) || !grantUntil.After(final.At) || !x.live() {
		return c.Denied
	}
	return nil
}
