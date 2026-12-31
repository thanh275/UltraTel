// Package delivery is internal to the chat service. It exposes no HTTP endpoint.
package delivery

import (
	"context"
	"database/sql"
	"regexp"
	"time"

	"ultratel.local/chat/internal/admin"
	c "ultratel.local/chat/internal/chatcore"
)

var label = regexp.MustCompile(`^[A-Za-z0-9_-]{1,96}$`)
var messageID = regexp.MustCompile(`^[a-f0-9]{32}$`)

const maxRevision = 9007199254740991

// Page is an ephemeral scheduling cursor. Do not persist it as evidence of
// delivery. On the last page resume from zero, including after an offline peer.
type Page struct {
	environment string
	revision    int64
	id          string
}

func (p Page) More() bool { return p.revision > 0 }
func restriction(e admin.Event) bool {
	if !label.MatchString(e.Environment) || !label.MatchString(e.Target) || !messageID.MatchString(e.ID) || e.Recipient.ID != "" || e.Revision < 1 || e.Revision > maxRevision || e.Created.IsZero() || e.Created.After(time.Now()) {
		return false
	}
	switch e.Topic {
	case "account.lock", "account.unlock", "account.revoke", "account.terminate":
		return e.Recipient.Generation > 0
	case "group.lock", "group.unlock":
		return e.Recipient.Generation == 0
	default:
		return false
	}
}

// Read only committed outbox metadata. Do not call with a browser or device
// identity. Use a restricted service connector and the pinned environment.
// No in-flight locks, no transport, no payload or credentials in the result.
// Multiple pollers may select the same row. The receiver must deduplicate on
// (environment, id, recipient, generation), re-authorize against current A3/G1,
// and atomically record the effect and the final receipt. An unlock is never
// authority to reopen a session. Read current state rather than replaying actions.
func PendingRestrictions(ctx context.Context, db *sql.DB, environment string, after Page, limit int) ([]admin.Event, Page, error) {
	if db == nil || ctx.Err() != nil || !label.MatchString(environment) || limit < 1 || limit > 64 || after != (Page{}) && (after.environment != environment || after.revision <= 0 || after.revision > maxRevision || !messageID.MatchString(after.id)) {
		return nil, Page{}, c.Unavailable
	}
	// Keep the first queued action per object and generation. A stalled device
	// must not starve unrelated objects. Account and group names can coincide.
	const query = `SELECT q.id,q.topic,q.target,q.recipient,q.generation,q.revision,q.created,
 q.payload='{}'::jsonb AND q.revision<=d.revision AND q.created<=clock_timestamp()
 FROM d1.outbox q JOIN d1.control d ON d.singleton AND d.environment=$1
 WHERE q.status='queued' AND q.topic IN ('account.lock','account.unlock','account.revoke','account.terminate','group.lock','group.unlock')
 AND (q.revision,q.id COLLATE "C")>($2::bigint,$3::text COLLATE "C")
 AND NOT EXISTS (SELECT FROM d1.outbox b WHERE b.status='queued' AND b.target=q.target
 AND b.generation=q.generation AND b.recipient=q.recipient
 AND b.topic IN ('account.lock','account.unlock','account.revoke','account.terminate','group.lock','group.unlock')
 AND split_part(b.topic,'.',1)=split_part(q.topic,'.',1) AND (b.revision,b.id COLLATE "C")<(q.revision,q.id COLLATE "C"))
 ORDER BY q.revision,q.id COLLATE "C" LIMIT $4`
	// A join with a missing environment would look like an idle queue. Prove it
	// exists in the same read-only snapshot even when there are no pending rows.
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return nil, Page{}, c.Unavailable
	}
	defer tx.Rollback()
	var current int64
	if tx.QueryRowContext(ctx, `SELECT revision FROM d1.control WHERE singleton AND environment=$1`, environment).Scan(&current) != nil || current < 1 || current > maxRevision || after.revision > current {
		return nil, Page{}, c.Unavailable
	}
	rows, err := tx.QueryContext(ctx, query, environment, after.revision, after.id, limit)
	if err != nil {
		return nil, Page{}, c.Unavailable
	}
	defer rows.Close()
	out := make([]admin.Event, 0, limit)
	cursor := after
	for rows.Next() {
		e := admin.Event{Environment: environment}
		var ok bool
		if rows.Scan(&e.ID, &e.Topic, &e.Target, &e.Recipient.ID, &e.Recipient.Generation, &e.Revision, &e.Created, &ok) != nil || !ok || !restriction(e) || e.Revision < cursor.revision || e.Revision == cursor.revision && e.ID <= cursor.id {
			return nil, Page{}, c.Unavailable
		}
		e.Created = e.Created.UTC()
		out = append(out, e)
		cursor = Page{environment, e.Revision, e.ID}
	}
	if rows.Err() != nil || rows.Close() != nil || ctx.Err() != nil || tx.Commit() != nil {
		return nil, Page{}, c.Unavailable
	}
	if len(out) < limit {
		cursor = Page{}
	}
	return out, cursor, nil
}
