package m3flow

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"time"

	c "ultratel.local/chat/internal/chatcore"
	m "ultratel.local/chat/internal/messages"
)

// The trusted content issuer verifies source-to-envelope correspondence and
// content class before staging. The HTTP body supplies neither decision.
type copyDelivery struct {
	Command                                           c.Command
	Source                                            c.Sealed
	SourceID                                          string
	SourceRevision, SourceSeq, FromVersion, ToVersion uint64
	Envelope                                          c.Sealed
	Until                                             time.Time
	Class                                             string
}

// Canonical completion evidence lives under a domain distinct from
// the unspent grant. The original grant cannot be replayed as a receipt.
type copyCompletion struct {
	Delivery   copyDelivery
	Scope      []byte
	Event      string
	Allocation m.Allocation
}

func (v RoomRows) completedCopyAAD(cmd c.Command, ref string) []byte {
	raw, _ := json.Marshal([]any{"authority.copy_delivery.completed.v1", v.Environment, cmd, ref})
	return raw
}

func copyClass(kind, class string) bool {
	switch kind {
	case "text":
		return class == "text" || class == "emoji" || class == "link"
	case "poll":
		return class == "poll"
	case "contact", "location":
		return class == "text"
	}
	return false
}
func validCopyInput(in CopyInput) bool {
	return copyHTTPID.MatchString(in.Chat) && copyHTTPID.MatchString(in.Target) && copyHTTPID.MatchString(in.Source) &&
		in.Revision > 0 && in.Revision <= roomLimit && privateHeaderValid(in.Envelope, 512)
}
func (v RoomRows) copyAAD(cmd c.Command, ref string) []byte {
	data, _ := json.Marshal([]any{"authority.copy_delivery.v1", v.Environment, cmd, ref})
	return data
}

// StageCopy is only for the independent protected issuer. Its transaction
// must also issue the fresh lease with the dedicated purpose copy_message.
func (v RoomRows) StageCopy(ctx context.Context, tx *sql.Tx, a c.Actor, key string, in CopyInput, class string) error {
	if !validSession(a) || !validCopyInput(in) || !privateHeaderValid(key, 512) {
		return c.Invalid
	}
	if err := v.authorize(ctx, tx, a.Key(), ""); err != nil {
		return err
	}
	cmd, err := copyCommand(a.Ticket, key, in)
	if err != nil {
		return err
	}
	fresh, err := v.refresh(ctx, tx, a)
	if err != nil {
		return err
	}
	source, err := (m.MessageRows{Ctx: ctx, Tx: tx}).Load(in.Chat, in.Source)
	if err != nil {
		return err
	}
	if source.Version != in.Revision || source.Body.Ref == in.Envelope || source.Media != (m.Reference{}) ||
		!source.Body.Bound(source.Author, in.Chat, "message") || !copyClass(source.Kind, class) {
		return c.Denied
	}
	lease, err := lockCopyEnvelope(ctx, tx, fresh, in.Target, "message", in.Envelope)
	if err != nil {
		return err
	}
	from, _, err := v.LockRoom(ctx, tx, a.Key(), in.Chat)
	if err != nil || !source.Live(fresh, from) {
		return c.Denied
	}
	to, _, err := v.LockRoom(ctx, tx, a.Key(), in.Target)
	if err != nil || to.Check(fresh) != nil {
		return c.Denied
	}
	x := copyDelivery{Command: cmd, Source: source.Body, SourceID: source.ID, SourceRevision: source.Version, SourceSeq: source.Seq,
		FromVersion: from.Version, ToVersion: to.Version, Envelope: lease.Envelope, Until: lease.Until.UTC(), Class: class}
	data, err := json.Marshal(x)
	if err != nil {
		return c.Invalid
	}
	defer clear(data)
	sealed, err := v.Seal(ctx, v.copyAAD(cmd, in.Envelope), data)
	if err != nil || len(sealed) == 0 || len(sealed) > (4<<20)+32 || bytes.Equal(data, sealed) || ctx.Err() != nil {
		return c.Unavailable
	}
	return roomExec(ctx, tx, `INSERT INTO authority.copy_delivery(ref,environment,binding,sealed) VALUES($1,$2,$3,$4)`,
		in.Envelope, v.Environment, cmd.ContentBinding, sealed)
}

func (v RoomRows) copyGrant(ctx context.Context, tx *sql.Tx, a c.Actor, cmd c.Command, in CopyInput, source m.Message) (copyDelivery, error) {
	var none, x copyDelivery
	expected, err := copyCommand(a.Ticket, cmd.ID, in)
	if err != nil || !validSession(a) || !validCopyInput(in) || expected != cmd || cmd.Actor != a.Key() {
		return none, c.Denied
	}
	lease, err := lockCopyEnvelope(ctx, tx, a, in.Target, "message", in.Envelope)
	if err != nil {
		return none, err
	}
	var sealed []byte
	if tx.QueryRowContext(ctx, `SELECT sealed FROM authority.copy_delivery WHERE ref=$1 AND environment=$2 AND binding=$3
 AND event_id IS NULL AND message_id IS NULL AND seq IS NULL FOR UPDATE`, in.Envelope, v.Environment, cmd.ContentBinding).Scan(&sealed) != nil ||
		len(sealed) == 0 || len(sealed) > (4<<20)+32 {
		return none, c.Denied
	}
	raw, err := v.Open(ctx, v.copyAAD(cmd, in.Envelope), sealed)
	defer clear(raw)
	if err != nil || json.Unmarshal(raw, &x) != nil {
		return none, c.Stale
	}
	canonical, err := json.Marshal(x)
	defer clear(canonical)
	if err != nil || !bytes.Equal(canonical, raw) || ctx.Err() != nil {
		return none, c.Stale
	}
	if x.Command != cmd || x.FromVersion == 0 || x.ToVersion == 0 || x.Envelope != lease.Envelope || !x.Until.Equal(lease.Until) ||
		x.Source != source.Body || x.Source.Ref == in.Envelope || !x.Source.Bound(source.Author, in.Chat, "message") ||
		source.Media != (m.Reference{}) || source.Room != in.Chat || source.ID != in.Source || x.SourceID != in.Source ||
		source.Version != in.Revision || x.SourceRevision != in.Revision || x.SourceSeq != source.Seq || !copyClass(source.Kind, x.Class) {
		return none, c.Denied
	}
	return x, nil
}

func (v RoomRows) consumeCopy(ctx context.Context, tx *sql.Tx, a c.Actor, claim copyDelivery, event string, alloc m.Allocation) error {
	if !claim.Envelope.Bound(a.Key(), claim.Command.Resource, "message") || event == "" || alloc.Seq == 0 || alloc.ID == "" {
		return c.Denied
	}
	scope, err := readScopeHash(a.Ticket)
	if err != nil {
		return err
	}
	if !validSession(a) || claim.Command.Actor != a.Key() || claim.Command.Kind != "copyMessage" ||
		alloc.Policy == 0 || alloc.Seq > roomLimit || !a.At.Before(claim.Until) || alloc.ID == event || len(scope) == 0 {
		return c.Denied
	}
	data, err := json.Marshal(copyCompletion{claim, scope, event, alloc})
	if err != nil {
		return c.Invalid
	}
	defer clear(data)
	sealed, err := v.Seal(ctx, v.completedCopyAAD(claim.Command, claim.Envelope.Ref), data)
	if err != nil || len(sealed) == 0 || len(sealed) > (4<<20)+32 || bytes.Equal(sealed, data) || ctx.Err() != nil {
		return c.Unavailable
	}
	if err = roomExec(ctx, tx, `UPDATE authority.copy_delivery SET event_id=$4,message_id=$5,seq=$6,sealed=$7
 WHERE ref=$1 AND environment=$2 AND binding=$3 AND event_id IS NULL AND message_id IS NULL AND seq IS NULL`,
		claim.Envelope.Ref, v.Environment, claim.Command.ContentBinding, event, alloc.ID, alloc.Seq, sealed); err != nil {
		return err
	}
	return roomExec(ctx, tx, `UPDATE m2.reference_leases SET revoked=true
 WHERE ref=$1 AND purpose='copy_message' AND owner_id=$2 AND generation=$3 AND room=$4 AND scope_hash=$5
 AND ref_version=$6 AND until_at=$7 AND NOT revoked AND until_at>clock_timestamp()`,
		claim.Envelope.Ref, a.Key().ID, a.Key().Generation, claim.Command.Resource, scope, claim.Envelope.Version, claim.Until)
}
