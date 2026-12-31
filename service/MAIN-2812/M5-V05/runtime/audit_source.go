package m5runtime

import (
	"context"
	"database/sql"
	"time"

	"ultratel.local/chat/internal/admin"
)

// AuditRow is internal to the reconciler. Actor, Reason and Change must only
// participate in the private command digest. Payload is a digest, never text.
type AuditRow struct {
	Event                                            admin.Event
	Outcome, Binding, Actor, Reason, Change, Payload string
	At                                               time.Time
	Signature                                        []byte
	Snapshot                                         string
	Captured                                         time.Time
	Bytes                                            int64
	Items                                            int
	Watermark                                        uint64
}

// AuditPage is an in-process keyset cursor scoped to one pool and one phase.
// A zero cursor starts the next sweep. Late arrivals behind a cursor are
// visible on a new sweep, not guaranteed to appear during the current sweep.
type AuditPage struct {
	db                 *sql.DB
	environment, phase string
	seq                int64
	id, recipient      string
	generation         uint64
}

func (p AuditPage) More() bool { return p.db != nil }

// AuditDB requires a separate provisioned reader pool with column-level grants.
// The deployer verifies physical isolation, transport and executable grants.
// Never use a public, owner, delivery or independent journal writer connection.
type AuditDB struct {
	DB          *sql.DB
	Environment string
}

// Verify the actual transaction's role before reading data. No inherited
// roles, RLS-filtered tables, grants to read payload/settings or session tables,
// or table/column mutation rights in D1, N1 and authority.
const auditReaderGuard = `SELECT t.revision, current_user=session_user
 AND current_setting('transaction_read_only')='on'
 AND NOT (r.rolsuper OR r.rolbypassrls OR r.rolcreaterole OR r.rolcreatedb OR r.rolreplication)
 AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_auth_members m WHERE m.member=r.oid)
 AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_namespace n
 WHERE n.nspname IN ('d1','n1','authority') AND
 (n.nspowner=r.oid OR has_schema_privilege(current_user,n.oid,'CREATE')))
 AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON c.relnamespace=n.oid
 WHERE n.nspname IN ('d1','n1','authority') AND c.relkind IN ('r','p','v','m','f') AND (
 c.relowner=r.oid OR has_table_privilege(current_user,c.oid,'INSERT,UPDATE,DELETE,TRIGGER,TRUNCATE')
 OR has_any_column_privilege(current_user,c.oid,'INSERT,UPDATE')
 OR (has_any_column_privilege(current_user,c.oid,'SELECT') AND
 (c.relrowsecurity OR (n.nspname,c.relname) NOT IN (('d1','control'),('d1','outbox'),('d1','audit'),('d1','backups'),('n1','inbox'),('n1','final_notice'))))))
 AND has_any_column_privilege(current_user,'d1.outbox','SELECT')=($2::text<>'command')
 AND has_any_column_privilege(current_user,'d1.audit','SELECT')=($2 IN ('command','backup'))
 AND has_column_privilege(current_user,'d1.audit','reason','SELECT')=($2='command')
 AND has_column_privilege(current_user,'d1.audit','change','SELECT')=($2='command')
 AND has_any_column_privilege(current_user,'d1.backups','SELECT')=($2='backup')
 AND has_any_column_privilege(current_user,'n1.inbox','SELECT')=($2='notice')
 AND has_any_column_privilege(current_user,'n1.final_notice','SELECT')=($2='notice')
 AND NOT has_column_privilege(current_user,'d1.outbox','payload','SELECT')
 AND NOT has_column_privilege(current_user,'d1.control','settings','SELECT')
 FROM d1.control t JOIN pg_catalog.pg_roles r ON r.rolname=current_user
 WHERE t.singleton AND t.environment=$1 AND t.revision>0`

const auditCommands = `SELECT seq,id,action,target,after_revision,at_time,outcome,binding,actor,reason,change
 FROM d1.audit WHERE outcome IN ('committed','queued') AND seq>$1 ORDER BY seq LIMIT $2`

const auditEvent = `SELECT o.id,o.recipient,o.generation,o.topic,o.target,o.revision,o.created,o.status`

// Use bytewise order for the composite primary key. One look-ahead row
// decides More without consuming the first record of the following page.
const auditTail = ` AND ($1::boolean OR
 (o.id COLLATE "C",o.recipient COLLATE "C",o.generation)>($2::text,$3::text,$4::bigint))
 ORDER BY o.id COLLATE "C",o.recipient COLLATE "C",o.generation LIMIT $5`

const auditControls = auditEvent + `
 FROM d1.outbox o WHERE o.status IN ('delivered','failed')
 AND o.topic NOT IN ('notice.one','notice.all','backup.run')` + auditTail

const auditNotices = auditEvent + `,i.payload_sha,f.signed_at,f.signature
 FROM d1.outbox o LEFT JOIN n1.inbox i
 ON i.environment=$6 AND i.id=o.id AND i.recipient=o.recipient AND i.generation=o.generation
 AND i.topic=o.topic AND i.target=o.target AND i.revision=o.revision AND i.created=o.created
 LEFT JOIN n1.final_notice f
 ON f.environment=i.environment AND f.id=i.id AND f.recipient=i.recipient
 AND f.generation=i.generation AND f.outcome=o.status
 WHERE o.topic IN ('notice.one','notice.all') AND o.status IN ('delivered','failed')` + auditTail

// Do not mask missing or duplicate evidence. A missing binding remains
// unresolved and must never be promoted to a successful reconciliation.
const auditBackups = auditEvent + `,
 (SELECT CASE WHEN count(*)=1 AND bool_and(a.actor='worker' AND a.action=o.topic
 AND a.target=o.target AND a.before_revision=o.revision AND a.after_revision=o.revision)
 THEN min(a.binding) END FROM d1.audit a WHERE a.id=o.id AND a.outcome='verified'),
 b.snapshot,b.captured,b.completed,b.bytes,b.items,b.high_water::text
 FROM d1.outbox o LEFT JOIN d1.backups b ON b.job=o.id
 WHERE o.topic='backup.run' AND o.status='verified'` + auditTail

func (p AuditPage) query(phase, env string, limit int) (string, []any) {
	args := []any{!p.More(), p.id, p.recipient, p.generation, limit + 1}
	switch phase {
	case "command":
		return auditCommands, []any{p.seq, limit + 1}
	case "notice":
		return auditNotices, append(args, env)
	case "control":
		return auditControls, args
	case "backup":
		return auditBackups, args
	}
	return "", nil
}

func (r *AuditRow) scan(rows *sql.Rows, cur *AuditPage) error {
	e := &r.Event
	e.Environment = cur.environment
	if cur.phase == "command" {
		var seq int64
		if rows.Scan(&seq, &e.ID, &e.Topic, &e.Target, &e.Revision, &e.Created, &r.Outcome, &r.Binding, &r.Actor, &r.Reason, &r.Change) != nil || seq <= cur.seq {
			return unavailable
		}
		cur.seq = seq
		e.Created = e.Created.UTC()
		r.At = e.Created
		return nil
	}
	cols := []any{&e.ID, &e.Recipient.ID, &e.Recipient.Generation, &e.Topic, &e.Target, &e.Revision, &e.Created, &r.Outcome}
	var binding, snapshot, payload, signed sql.NullString
	var captured, completed sql.NullTime
	var total sql.NullInt64
	var items sql.Null[int]
	var watermark sql.Null[uint64]
	var sig []byte
	switch cur.phase {
	case "notice":
		cols = append(cols, &payload, &signed, &sig)
	case "backup":
		cols = append(cols, &binding, &snapshot, &captured, &completed, &total, &items, &watermark)
	}
	if rows.Scan(cols...) != nil {
		return unavailable
	}
	e.Created = e.Created.UTC()
	r.Payload = payload.String
	if signed.Valid && payload.Valid && len(sig) > 0 {
		if t, err := time.Parse(time.RFC3339Nano, signed.String); err == nil && t.Format(time.RFC3339Nano) == signed.String {
			r.At = t
			r.Signature = sig
		}
	}
	if binding.Valid && snapshot.Valid && captured.Valid && completed.Valid && total.Valid && items.Valid && watermark.Valid {
		r.Binding = binding.String
		r.Snapshot = snapshot.String
		r.Captured = captured.Time.UTC()
		r.At = completed.Time.UTC()
		r.Bytes = total.Int64
		r.Items = items.V
		r.Watermark = watermark.V
	}
	cur.id, cur.recipient, cur.generation = e.ID, e.Recipient.ID, e.Recipient.Generation
	return nil
}

// Page returns local facts only. A terminal row with no proof still advances
// the cursor. The caller verifies signatures, authority and independent records.
func (d AuditDB) Page(parent context.Context, phase string, after AuditPage, limit int) ([]AuditRow, AuditPage, error) {
	fail := func() ([]AuditRow, AuditPage, error) { return nil, AuditPage{}, unavailable }
	if parent == nil || parent.Err() != nil || limit < 1 || limit > 64 || d.DB == nil || !label.MatchString(d.Environment) ||
		after != (AuditPage{}) && (after.db != d.DB || after.environment != d.Environment || after.phase != phase) {
		return fail()
	}
	query, args := after.query(phase, d.Environment, limit)
	if query == "" {
		return fail()
	}
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	tx, err := d.DB.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return fail()
	}
	defer tx.Rollback()
	var revision int64
	var allowed bool
	if tx.QueryRowContext(ctx, auditReaderGuard, d.Environment, phase).Scan(&revision, &allowed) != nil || !allowed || revision <= 0 {
		return fail()
	}
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return fail()
	}
	defer rows.Close()
	result := make([]AuditRow, 0, limit)
	var next AuditPage
	for rows.Next() {
		if len(result) == limit {
			next = after
			break
		}
		cur := after
		cur.db, cur.environment, cur.phase = d.DB, d.Environment, phase
		var row AuditRow
		if row.scan(rows, &cur) != nil || row.Event.Revision > revision {
			return fail()
		}
		if after.More() && phase != "command" && (cur.id < after.id ||
			cur.id == after.id && (cur.recipient < after.recipient ||
				cur.recipient == after.recipient && cur.generation <= after.generation)) {
			return fail()
		}
		after = cur
		result = append(result, row)
	}
	if rows.Close() != nil || rows.Err() != nil || ctx.Err() != nil || tx.Commit() != nil {
		return fail()
	}
	return result, next, nil
}
