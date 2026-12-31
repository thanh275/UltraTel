package m3flow

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"ultratel.local/chat/internal/admin"
	"ultratel.local/chat/internal/alerts"
	c "ultratel.local/chat/internal/chatcore"
)

// Scope the two streams before the shared keyset, seen and limit filters.
// Admin IDs are 32 hex digits. The per-ticket stream has an independent
// p_/e_ namespace, including when both timestamps have identical precision.
// No notice appears in a message history, full-text search or preview.
func (r *messageRead) noticeBatch(room c.Room, before any, anchor, only string, includeSeen bool) ([]noticeRecord, error) {
	k := r.actor.Key()
	seat, ok := room.Seat(k)
	if !ok || room.Kind != c.Official || room.Check(r.actor) != nil || includeSeen && only == "" {
		return nil, c.Denied
	}
	scope, err := mutationScope(r.service.rooms.Environment, r.actor.Ticket)
	if err != nil {
		return nil, c.Denied
	}
	const query = `WITH notices AS (
 SELECT false AS security,id,topic,target,revision,created,staged,reference,payload_sha,kind,signed_at,signature
 FROM authority.issued_notice WHERE environment=$1 AND recipient=$2 AND generation=$3
 UNION ALL
 SELECT true,id,'','',revision,created,staged,reference,'',kind,'',NULL::bytea
 FROM authority.issued_security WHERE environment=$1 AND recipient=$2 AND generation=$3
 AND room_id=$9 AND ticket_hash=$10 AND issued_epoch=$11 AND scope_hash=$13
 )
 SELECT n.security,n.id,n.topic,n.target,n.revision,n.created,n.staged,n.reference,n.payload_sha,n.kind,n.signed_at,n.signature
 FROM notices n
 WHERE n.revision>$4 AND n.revision>=$5
 AND ($6::timestamptz IS NULL OR (n.created,n.id COLLATE "C")<($6,$7::text))
 AND ($8::text='' OR n.reference=$8)
 AND ($12::boolean OR NOT EXISTS(SELECT FROM authority.notice_seen s WHERE s.environment=$1 AND s.owner_id=$2
 AND s.generation=$3 AND s.reference=n.reference))
 ORDER BY n.created DESC,n.id COLLATE "C" DESC LIMIT 101`
	rows, err := r.tx.QueryContext(r.ctx, query, r.service.rooms.Environment, k.ID, k.Generation,
		max(seat.Cutover, seat.ClearedThrough), seat.HistoryFloor, before, anchor, only, room.ID, r.scope[:], r.witness[2], includeSeen, scope)
	if err != nil {
		return nil, c.Unavailable
	}
	defer rows.Close()
	batch := make([]noticeRecord, 0, 101)
	for rows.Next() {
		z := noticeRecord{event: admin.Event{Environment: r.service.rooms.Environment, Recipient: k}}
		e := &z.event
		if rows.Scan(&z.security, &e.ID, &e.Topic, &e.Target, &e.Revision, &e.Created, &z.staged, &z.ref, &z.digest, &z.kind, &z.signed, &z.signature) != nil {
			return nil, c.Unavailable
		}
		e.Created = e.Created.UTC()
		batch = append(batch, z)
	}
	if rows.Close() != nil || rows.Err() != nil || len(batch) > 101 {
		return nil, c.Unavailable
	}
	return batch, nil
}

// The digest is a locator, never authority. The restricted SQL view joins
// the final claim, original owner and seat, authenticated dispatch, and
// exact accepted ticket/event receipt. The caller holds live actor, device
// and seat locks and rechecks them at projection and acknowledgement.
func (r *messageRead) securityRef(room c.Room, z noticeRecord) bool {
	e := z.event
	if e.Topic != "" || e.Target != "" || z.digest != "" || z.signed != "" || len(z.signature) != 0 ||
		len(e.ID) != 50 || !messageToken.MatchString(e.ID[2:]) {
		return false
	}
	switch z.kind {
	case "wrong_pin", "new_device":
		if !strings.HasPrefix(e.ID, "p_") {
			return false
		}
	case "identity_changed":
		if !strings.HasPrefix(e.ID, "e_") {
			return false
		}
	default:
		return false
	}
	k := r.actor.Key()
	frame := fmt.Sprintf("authority.security.v1:%s:%s:%x:%d:%d:%x:%d:%s:%x",
		e.Environment, e.ID, k.ID, k.Generation, r.witness[2], room.ID, e.Revision, z.kind, r.scope[:])
	expected := sha256.Sum256([]byte(frame))
	return z.ref == hex.EncodeToString(expected[:])
}

func (r *messageRead) verifiedOfficial(room c.Room, z noticeRecord) (alerts.Notice, error) {
	var none alerts.Notice
	e, k := z.event, r.actor.Key()
	if e.Environment != r.service.rooms.Environment || e.Recipient != k || e.Revision <= 0 || e.Revision > roomLimit ||
		!room.CanSee(k, uint64(e.Revision)) || e.Created.IsZero() || z.staged.Before(e.Created) ||
		z.staged.After(r.actor.At) || !r.host.active(r.ctx, r.service) {
		return none, c.Denied
	}
	n := alerts.Notice{ID: z.ref, BodyRef: z.ref, Kind: z.kind, To: k}
	if z.security {
		if !r.securityRef(room, z) {
			return none, c.Denied
		}
		n.Source = "security"
	} else {
		expected, err := messageDigest([]any{e.Environment, e.ID, k})
		if err != nil || z.ref != hex.EncodeToString(expected[:]) || !roomIndexPattern.MatchString(z.digest) ||
			!(e.Topic == "notice.one" && e.Target == k.ID || e.Topic == "notice.all" && e.Target == "system") {
			return none, c.Denied
		}
		signed, err := time.Parse(time.RFC3339Nano, z.signed)
		if err != nil || signed.Location() != time.UTC || signed.Format(time.RFC3339Nano) != z.signed ||
			signed.Before(z.staged) || signed.After(r.actor.At) || !r.host.verify(e, z.digest, signed, z.signature) {
			return none, c.Denied
		}
		n.Source = "admin"
	}
	if !r.host.active(r.ctx, r.service) {
		return none, c.Denied
	}
	if _, ok, err := alerts.Official(r.actor, noticeFeed{z.ref: n}, z.ref, nil); err != nil || !ok {
		return none, c.Denied
	}
	return n, nil
}
