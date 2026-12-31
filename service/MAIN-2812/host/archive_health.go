package host

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"strconv"
	"time"

	"ultratel.local/chat/internal/backup"
	"ultratel.local/chat/internal/metricwire"
	"ultratel.local/chat/m5measure"
	"ultratel.local/chat/m5measure/bk"
	r "ultratel.local/chat/m5runtime"
	"ultratel.local/chat/snapshot"
)

// The health reader has no control, archive or settlement rights. In
// particular, RLS-filtered absence is not evidence of an empty history.
const archiveHealthRole = `SELECT current_user=session_user AND current_setting('transaction_read_only')='on'
 AND r.rolcanlogin AND NOT (r.rolsuper OR r.rolbypassrls OR r.rolcreatedb OR r.rolcreaterole OR r.rolreplication)
 AND NOT EXISTS(SELECT FROM pg_catalog.pg_auth_members m WHERE m.member=r.oid)
 AND NOT has_database_privilege(current_user,current_database(),'CREATE')
 AND NOT EXISTS(SELECT FROM pg_catalog.pg_database WHERE datname=current_database() AND datdba=r.oid)
 AND NOT EXISTS(SELECT FROM pg_catalog.pg_namespace n
   WHERE n.nspname NOT IN ('pg_catalog','information_schema') AND n.nspname !~ '^pg_'
   AND (n.nspowner=r.oid OR has_schema_privilege(current_user,n.oid,'CREATE')))
 AND NOT EXISTS(SELECT FROM pg_catalog.pg_proc f JOIN pg_catalog.pg_namespace n ON n.oid=f.pronamespace
   WHERE n.nspname NOT IN ('pg_catalog','information_schema') AND n.nspname !~ '^pg_'
   AND (f.proowner=r.oid OR (f.prosecdef AND has_function_privilege(current_user,f.oid,'EXECUTE'))))
 AND NOT EXISTS(SELECT FROM pg_catalog.pg_class s JOIN pg_catalog.pg_namespace n ON n.oid=s.relnamespace
   WHERE n.nspname NOT IN ('pg_catalog','information_schema') AND n.nspname !~ '^pg_' AND s.relkind='S'
   AND (s.relowner=r.oid OR has_sequence_privilege(current_user,s.oid,'USAGE,UPDATE,SELECT')))
 AND NOT has_column_privilege(current_user,'d1.control','settings','SELECT')
 AND NOT has_column_privilege(current_user,'d1.outbox','payload','SELECT')
 AND NOT has_column_privilege(current_user,'d1.audit','change','SELECT')
 AND NOT has_column_privilege(current_user,'d1.audit','reason','SELECT')
 AND NOT EXISTS(SELECT FROM pg_catalog.pg_class t JOIN pg_catalog.pg_namespace n ON n.oid=t.relnamespace
    WHERE n.nspname NOT IN ('pg_catalog','information_schema') AND n.nspname !~ '^pg_'
    AND t.relkind IN ('r','p','m','v','f')
    AND (t.relowner=r.oid OR n.nspowner=r.oid
      OR EXISTS(SELECT FROM pg_catalog.aclexplode(t.relacl) a
           WHERE a.grantee IN (0,r.oid) AND (a.privilege_type<>'SELECT' OR a.is_grantable))
      OR EXISTS(SELECT FROM pg_catalog.pg_attribute col
           CROSS JOIN LATERAL pg_catalog.aclexplode(col.attacl) a
           WHERE col.attrelid=t.oid AND col.attnum>0 AND NOT col.attisdropped
             AND a.grantee IN (0,r.oid) AND (a.privilege_type<>'SELECT' OR a.is_grantable))
      OR has_table_privilege(current_user,t.oid,'INSERT,UPDATE,DELETE,TRIGGER,TRUNCATE,REFERENCES')
      OR has_any_column_privilege(current_user,t.oid,'INSERT,UPDATE,REFERENCES')
      OR (has_any_column_privilege(current_user,t.oid,'SELECT')
        AND (t.relkind<>'r' OR t.relrowsecurity OR n.nspname<>'d1' OR t.relname NOT IN ('control','backups','outbox','audit')))))
 FROM pg_catalog.pg_roles r JOIN d1.control d ON d.singleton AND d.environment=$1 AND d.revision>0
 WHERE r.rolname=current_user`

const archiveHealthMatch = `SELECT EXISTS(
 SELECT FROM d1.backups b JOIN d1.outbox o ON o.id=b.job
 JOIN d1.control d ON d.singleton AND d.environment=$1 AND d.revision>=o.revision
 WHERE b.snapshot=$2 AND b.completed=$3 AND b.high_water=$4::numeric
 AND b.items=$5 AND b.bytes=$6 AND b.captured BETWEEN o.created AND b.completed
 AND b.completed<=transaction_timestamp() AND b.job=$7 AND b.captured=$8
 AND o.created=$9 AND o.revision=$10
 AND (SELECT max(x.completed) FROM d1.backups x WHERE x.snapshot<>b.snapshot)
       IS NOT DISTINCT FROM $11::timestamptz
 AND o.topic='backup.run' AND o.target='system' AND o.recipient='' AND o.generation=0
 AND o.revision>0 AND o.status='verified' AND o.id ~ '^([0-9a-f]{32}|[0-9a-f]{64})$'
 AND NOT EXISTS(SELECT FROM d1.backups x WHERE x.snapshot<>b.snapshot AND x.completed>=b.completed)
 AND (SELECT count(*) FROM d1.outbox x WHERE x.id=b.job)=1
 AND (SELECT count(*)=1 AND bool_and(a.actor='worker' AND a.action=o.topic AND a.target=o.target
       AND a.before_revision=o.revision AND a.after_revision=o.revision AND a.binding=$12)
      FROM d1.audit a WHERE a.id=o.id AND a.outcome='verified'))`

// ArchiveHealthProof reads the immutable original on the authenticated Mac
// link. Pin the signing key independently of the proof and the metric key.
type ArchiveHealthProof struct {
	Mac  ed25519.PublicKey
	Read func(context.Context, string, string) (r.MacProof, error)
}

var archiveJobID = regexp.MustCompile(`^([0-9a-f]{32}|[0-9a-f]{64})$`)

func acceptedMacCompletion(p r.MacProof, mac ed25519.PublicKey, env string, last snapshot.Receipt) bool {
	f, b := p.Final, p.Completion
	e, plan := f.Event, b.Schedule
	// Compare instants independently from the wire representation. Never
	// modify f or b: the exact serialized values are signed and digested.
	observed := b.Receipt
	if !observed.At.Equal(last.At) || !f.At.Equal(last.At) || last.At.IsZero() {
		return false
	}
	observed.At = last.At
	if len(mac) != ed25519.PublicKeySize || bytes.Equal(mac, make([]byte, ed25519.PublicKeySize)) || len(p.Signature) != ed25519.SignatureSize ||
		f.Domain != "UltraTel/D1/final/v1" || f.Outcome != "verified" || observed != last || last.Environment != env ||
		!archiveJobID.MatchString(e.ID) || e.Environment != env || e.Target != "system" || e.Topic != "backup.run" ||
		e.Recipient.ID != "" || e.Recipient.Generation != 0 || e.Revision <= 0 || e.Revision > 9007199254740991 ||
		e.Created.IsZero() || e.Created.Nanosecond()%1000 != 0 ||
		f.At.Nanosecond()%1000 != 0 || f.At.After(time.Now()) ||
		plan.Previous.Location() != time.UTC || plan.Previous.Nanosecond()%1000 != 0 ||
		plan.EveryHours < 1 || plan.EveryHours > 8760 || plan.KeepDays < 1 || plan.KeepDays > 36500 {
		return false
	}
	raw, err := json.Marshal(f)
	if err != nil || !ed25519.Verify(mac, raw, p.Signature) {
		return false
	}
	m, err := backup.Seal(b.Pin)
	if err != nil || m.Environment != env || m.ID != last.Snapshot || m.At.Nanosecond()%1000 != 0 ||
		m.At.Before(e.Created) || !m.At.After(plan.Previous) || last.At.Before(m.At) ||
		last.Items != len(m.Items) || last.Bytes != m.Bytes || last.Watermark != m.Ledger {
		return false
	}
	b.Pin.Manifest = m
	// Exactly admin.binding(admin.BackupCompletion), including the entire
	// authenticated pin, receipt and schedule at the time of settlement.
	body, err := json.Marshal(b)
	if err != nil {
		return false
	}
	digest := sha256.Sum256(body)
	return hex.EncodeToString(digest[:]) == f.PayloadSHA256
}

func archiveAcceptance(ctx context.Context, db *sql.DB, env string, last snapshot.Receipt, absent bool, evidence ArchiveHealthProof, live func(context.Context) bool) error {
	if !live(ctx) {
		return measure.Unavailable
	}
	var proof r.MacProof
	if !absent {
		var err error
		proof, err = evidence.Read(ctx, env, last.Snapshot)
		if err != nil || !live(ctx) || !acceptedMacCompletion(proof, evidence.Mac, env, last) {
			return measure.Unavailable
		}
	}
	if !live(ctx) {
		return measure.Unavailable
	}
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return measure.Unavailable
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `SET LOCAL search_path = pg_catalog, pg_temp`); err != nil || !live(ctx) {
		return measure.Unavailable
	}
	var allowed, match bool
	if tx.QueryRowContext(ctx, archiveHealthRole, env).Scan(&allowed) != nil || !allowed || !live(ctx) {
		return measure.Unavailable
	}
	if absent {
		const empty = `SELECT NOT EXISTS(SELECT FROM d1.backups)
 AND NOT EXISTS(SELECT FROM d1.outbox WHERE topic='backup.run' AND status='verified')
 AND NOT EXISTS(SELECT FROM d1.audit WHERE action='backup.run' AND outcome='verified')`
		if last != (snapshot.Receipt{}) || tx.QueryRowContext(ctx, empty).Scan(&match) != nil {
			return measure.Unavailable
		}
	} else {
		e := proof.Final.Event
		var previous any
		if at := proof.Completion.Schedule.Previous; !at.IsZero() {
			previous = at
		}
		if tx.QueryRowContext(ctx, archiveHealthMatch, env, last.Snapshot, last.At, strconv.FormatUint(last.Watermark, 10), last.Items, last.Bytes,
			e.ID, proof.Completion.Pin.Manifest.At, e.Created, e.Revision, previous, proof.Final.PayloadSHA256).Scan(&match) != nil {
			return measure.Unavailable
		}
	}
	if !match || !live(ctx) || tx.Commit() != nil || !live(ctx) {
		return measure.Unavailable
	}
	return nil
}

// PublishArchiveHealth runs on the independently authenticated source. The
// Mac supplies a consistent window and its original receipt. D1 independently
// confirms the same latest completion. Neither database can sign a metric.
func PublishArchiveHealth(ctx context.Context, pin metricwire.Pin, read bk.Read, accepted *sql.DB, evidence ArchiveHealthProof, current func(context.Context) bool, sign metricwire.Sign, submit measure.Submit) error {
	if ownerNil(ctx) || accepted == nil || read == nil || current == nil || sign == nil || submit == nil ||
		pin.Name != "backup" || !pin.Valid() || evidence.Read == nil || len(evidence.Mac) != ed25519.PublicKeySize ||
		bytes.Equal(evidence.Mac, pin.Key) || bytes.Equal(evidence.Mac, make([]byte, ed25519.PublicKeySize)) {
		return measure.Unavailable
	}
	pin.Key = bytes.Clone(pin.Key)
	evidence.Mac = bytes.Clone(evidence.Mac)
	live := func(c context.Context) bool {
		until, ok := c.Deadline()
		return ok && c.Err() == nil && time.Now().Before(until) && current(c) && c.Err() == nil && time.Now().Before(until)
	}
	if !live(ctx) {
		return measure.Unavailable
	}
	observe := func(c context.Context) (bk.State, error) {
		if !live(c) {
			return bk.State{}, measure.Unavailable
		}
		state, err := read(c)
		if err != nil || !live(c) || !state.Window.Valid(pin) {
			return bk.State{}, measure.Unavailable
		}
		if state.Absent && archiveAcceptance(c, accepted, pin.Environment, state.Last, true, evidence, live) != nil {
			return bk.State{}, measure.Unavailable
		}
		return state, nil
	}
	confirm := func(c context.Context, env string, last snapshot.Receipt) error {
		if env != pin.Environment {
			return measure.Unavailable
		}
		return archiveAcceptance(c, accepted, env, last, false, evidence, live)
	}
	seal := func(c context.Context, raw []byte) ([]byte, error) {
		if !live(c) {
			return nil, measure.Unavailable
		}
		sig, err := sign(c, raw)
		if err != nil || !live(c) {
			return nil, measure.Unavailable
		}
		return bytes.Clone(sig), nil
	}
	send := func(c context.Context, name string, packet []byte) error {
		if name != pin.Name || !live(c) {
			return measure.Unavailable
		}
		if _, err := metricwire.Open(pin, packet); err != nil || submit(c, name, packet) != nil || !live(c) {
			return measure.Unavailable
		}
		return nil
	}
	if bk.Publish(ctx, pin, observe, confirm, seal, send) != nil || !live(ctx) {
		return measure.Unavailable
	}
	return nil
}
