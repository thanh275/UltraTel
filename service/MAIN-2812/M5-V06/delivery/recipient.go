package delivery

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"ultratel.local/chat/internal/admin"
	"ultratel.local/chat/internal/alerts"
	c "ultratel.local/chat/internal/chatcore"
)

// Scope must come from the trusted A3/G1 repository serialized with this tx.
// AccountEpoch is the account policy epoch at session issuance. Never use the
// device ticket epoch, PIN epoch or an epoch fetched from D1 to agree with itself.
type Scope struct {
	Actor        c.Actor
	Room         c.Room
	AccountEpoch int64
}

// CheckRoom is an additional gate, not a grant or a replacement for Fences.
// Use only for ordinary activity. Safety revocations and maintenance recovery
// have independent paths. Call before any data projection or grant is committed.
// The unit of work locks d1.control before metadata; rollback on any error.
func CheckRoom(ctx context.Context, tx *sql.Tx, s admin.Service, v Scope) error {
	if ctx.Err() != nil || tx == nil || s.DB == nil || !label.MatchString(s.Environment) || !label.MatchString(v.Actor.Key().ID) || v.AccountEpoch <= 0 || v.Room.Check(v.Actor) != nil {
		return c.Denied
	}
	group := ""
	switch v.Room.Kind {
	case c.Group:
		if !label.MatchString(v.Room.ID) {
			return c.Denied
		}
		group = v.Room.ID
	case c.Direct, c.Saved, c.Official:
	default:
		return c.Denied
	}
	if s.Authorize(ctx, tx, "activity", v.Actor.Key(), v.AccountEpoch, group) != nil {
		return c.Denied
	}
	return nil
}

// Source is unexported and has only one record, bound to one generation. It is
// constructed exclusively from the recipient's row in the environment database.
type source struct{ notice alerts.Notice }

func (s source) VerifiedNotice(id string) (alerts.Notice, error) {
	if id == "" || s.notice.ID != id || s.notice.BodyRef != id {
		return alerts.Notice{}, c.Denied
	}
	return s.notice, nil
}

type Projection struct {
	Event         admin.Event
	Notice        alerts.Notice
	Text          admin.Pair
	PayloadSHA256 string
}

func binding(v any) (string, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return "", c.Unavailable
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}
func editorial(v string) bool {
	return len(v) > 0 && len(v) <= 2048 && utf8.ValidString(v) && strings.TrimSpace(v) == v && strings.IndexFunc(v, func(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) }) < 0
}

// Inside an authorized N1 transaction, not a callback of Service.Deliver.
// The authenticated viewer and generation come from the locked A3 snapshot,
// never from a request. seen must be the authoritative recipient-local set.
// A true result is only a staging candidate. Commit projection and seen marker
// together before publishing. On retry, recover the prior committed receipt;
// a missing or failed operation must never be turned into an acknowledgement.
func ProjectNotice(ctx context.Context, tx *sql.Tx, s admin.Service, v Scope, id string, seen map[string]bool) (Projection, bool, error) {
	if v.Room.Kind != c.Official || s.Trust == nil || seen == nil || !messageID.MatchString(id) || CheckRoom(ctx, tx, s, v) != nil {
		return Projection{}, false, c.Denied
	}
	e := admin.Event{ID: id, Environment: s.Environment, Recipient: v.Actor.Key()}
	// Require an actual fan-out projection. Do not reconstruct eligibility from
	// the current list of active accounts or substitute a wildcard recipient.
	const query = `SELECT q.topic,q.target,q.revision,q.created,q.payload->>'kind',
 q.payload#>>'{text,vi}',q.payload#>>'{text,en}' FROM d1.outbox q
 JOIN d1.control d ON d.singleton AND d.environment=$1 AND d.revision>=q.revision
 WHERE q.id=$2 AND q.recipient=$3 AND q.generation=$4 AND q.status='queued'
 AND ((q.topic='notice.one' AND q.target=q.recipient) OR (q.topic='notice.all' AND q.target='system'))
 AND q.created<=clock_timestamp() AND q.payload=jsonb_build_object('kind',q.payload->>'kind','text',
 jsonb_build_object('vi',q.payload#>>'{text,vi}','en',q.payload#>>'{text,en}')) FOR SHARE OF q`
	var kind string
	var text admin.Pair
	err := tx.QueryRowContext(ctx, query, s.Environment, id, e.Recipient.ID, e.Recipient.Generation).Scan(&e.Topic, &e.Target, &e.Revision, &e.Created, &kind, &text.VI, &text.EN)
	if err != nil || e.Created.IsZero() || e.Created.After(time.Now()) || e.Revision < 1 || e.Revision > maxRevision || !editorial(text.VI) || !editorial(text.EN) || s.Trust.SafeText(ctx, "notice", text) != nil {
		return Projection{}, false, c.Denied
	}
	e.Created = e.Created.UTC()
	ref, err := binding([]any{e.Environment, e.ID, e.Recipient})
	if err != nil {
		return Projection{}, false, err
	}
	n := alerts.Notice{ID: ref, Source: "admin", Kind: kind, BodyRef: ref, To: e.Recipient}
	notice, fresh, err := admin.ReceiveNotice(v.Actor, source{n}, ref, seen)
	if err != nil || !fresh {
		return Projection{}, false, err
	}
	payload, err := binding([]any{notice, text})
	if err != nil || ctx.Err() != nil {
		return Projection{}, false, c.Unavailable
	}
	return Projection{Event: e, Notice: notice, Text: text, PayloadSHA256: payload}, true, nil
}
