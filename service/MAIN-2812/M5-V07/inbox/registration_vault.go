package inbox

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"time"

	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/identity"
)

// The receipt records the historical outcome of one exact operation. It
// never contains a bearer, credential envelope, ticket, raw phone or PIN.
// Bind the ciphertext to its immutable SQL locator and version transition.
type registrationRecord struct {
	Format           int
	Binding          RegistrationBinding
	Profile          identity.Registration
	MailRef, PairRef string
	After            uint64
	Step             identity.Step
	Room             string
	SessionUntil     time.Time
}

type receiptHead struct {
	Environment, ClaimID, Operation, Authorization, Flow string
	Before, After                                        uint64
	Pending                                              bool
}

func (x registrationRecord) head() receiptHead {
	b := x.Binding
	w := b.Witness
	return receiptHead{w.Environment, w.ClaimID, w.Operation, w.AuthorizationID, b.Request.FlowID, b.FlowVersion, x.After, x.Step == identity.Pending}
}
func (h receiptHead) aad() []byte {
	data, _ := json.Marshal([]any{"authority.registration_receipt.v1", h})
	return data
}

// The receipt relation was already read by claim in this transaction.
// Pin the reviewed function body (between the dollar quotes in
// registration_store.sql), its exact trigger and the append-only boundary.
// A successful INSERT alone cannot detect a missing or disabled guard.
func requireRegistrationCommit(ctx context.Context, tx *sql.Tx) error {
	const guard = `SELECT current_setting('transaction_isolation')='serializable'
 AND current_setting('session_replication_role')='origin' AND NOT pg_is_in_recovery()
 AND NOT has_schema_privilege(current_user,'authority','CREATE')
 AND NOT EXISTS(SELECT FROM pg_catalog.pg_roles WHERE rolname=current_user AND (rolsuper OR rolcreaterole OR rolbypassrls))
 AND EXISTS(SELECT FROM pg_catalog.pg_trigger t
 JOIN pg_catalog.pg_class r ON r.oid=t.tgrelid
 JOIN pg_catalog.pg_constraint k ON k.oid=t.tgconstraint AND k.conrelid=t.tgrelid
 JOIN pg_catalog.pg_proc p ON p.oid=t.tgfoid
 WHERE t.tgrelid='authority.registration_receipt'::regclass AND r.relkind='r'
 AND t.tgname='registration_commit' AND t.tgfoid='authority.check_registration_commit()'::regprocedure
 AND t.tgdeferrable AND t.tginitdeferred AND t.tgtype=5 AND t.tgenabled IN ('O','A')
 AND NOT t.tgisinternal AND t.tgqual IS NULL AND t.tgnargs=0
 AND k.contype='t' AND k.conname=t.tgname AND k.condeferrable AND k.condeferred AND k.convalidated
 AND k.connamespace=r.relnamespace AND NOT p.prosecdef AND p.proconfig=ARRAY['search_path=pg_catalog']
 AND p.prolang=(SELECT oid FROM pg_catalog.pg_language WHERE lanname='plpgsql')
 AND pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(p.prosrc,'UTF8')),'hex')
  ='f77319829334dbeacd92c3b8a960917e52cd72f72a4be848a2b189d8f46ee6d1'
 AND NOT pg_has_role(current_user,p.proowner,'MEMBER') AND NOT pg_has_role(current_user,r.relowner,'MEMBER')
 AND NOT has_table_privilege(current_user,r.oid,'UPDATE,DELETE,TRUNCATE,TRIGGER')
 AND NOT has_any_column_privilege(current_user,r.oid,'UPDATE')
 AND EXISTS(SELECT FROM pg_catalog.pg_trigger a WHERE a.tgrelid=r.oid AND a.tgname='registration_no_edit'
 AND a.tgtype=58 AND a.tgenabled IN ('O','A') AND a.tgqual IS NULL AND a.tgnargs=0
 AND a.tgfoid='d1.no_edit()'::regprocedure))`
	var ok bool
	if missingReceiver(ctx) || ctx.Err() != nil || tx == nil || tx.QueryRowContext(ctx, guard).Scan(&ok) != nil || !ok {
		return c.Unavailable
	}
	if _, err := tx.ExecContext(ctx, `SET CONSTRAINTS authority.registration_commit DEFERRED`); err != nil || ctx.Err() != nil {
		return c.Unavailable
	}
	return nil
}

func (t *registrationTurn) writeRecord(ctx context.Context, tx *sql.Tx, step identity.Step, n uint64, room string, until time.Time) error {
	b := t.issue.Binding
	x := registrationRecord{Format: 1, Binding: b, Profile: t.bound.profile, MailRef: t.mail, PairRef: t.who.PairRef, After: n, Step: step, Room: room, SessionUntil: until}
	h := x.head()
	raw, err := json.Marshal(x)
	defer clear(raw)
	if err != nil || len(raw) > 65536 || !t.live(ctx) {
		return c.Unavailable
	}
	input := bytes.Clone(raw)
	defer clear(input)
	sealed, err := t.issue.Flows.Seal(ctx, h.aad(), input)
	defer clear(sealed)
	if err != nil || len(sealed) == 0 || len(sealed) > 131072 || bytes.Equal(sealed, raw) || !t.live(ctx) {
		return c.Unavailable
	}
	const q = `INSERT INTO authority.registration_receipt
 (environment,claim_id,operation,authorization_id,flow_id,before_version,after_version,pending,
 deadline,account_id,session_digest,session_until,room_id,sealed)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)`
	if requireRegistrationCommit(ctx, tx) != nil || !t.sample(ctx, tx) {
		return c.Unavailable
	}
	var account, digest, end, official any
	if !h.Pending {
		if !until.After(t.lastDB) || !until.After(time.Now().UTC()) {
			return c.Stale
		}
		account, digest, end, official = b.RegisterID, b.SessionDigest[:], until, room
	}
	t.receiptFloor = t.lastDB
	if registrationOne(tx.ExecContext(ctx, q, h.Environment, h.ClaimID, h.Operation, h.Authorization, h.Flow, h.Before, h.After, h.Pending,
		b.deadline(), account, digest, end, official, sealed)) != nil {
		return c.Stale
	}
	got, err := t.record(ctx, tx, false)
	if err != nil || got != x {
		return c.Stale
	}
	return nil
}

func (t *registrationTurn) record(ctx context.Context, tx *sql.Tx, prior bool) (registrationRecord, error) {
	var empty, x registrationRecord
	if tx == nil || !t.live(ctx) {
		return empty, c.Denied
	}
	b := t.issue.Binding
	const head = `SELECT environment,claim_id,operation,authorization_id,flow_id,before_version,after_version,pending,sealed,
 created,deadline,account_id,session_digest,session_until,room_id
 FROM authority.registration_receipt WHERE environment=$1 AND `
	q := head + `(operation=$2 OR claim_id=$3 OR authorization_id=$4)`
	args := []any{b.Witness.Environment, b.Witness.Operation, b.Witness.ClaimID, b.Witness.AuthorizationID}
	if prior {
		q = head + `flow_id=$2 AND after_version=$3 AND pending AND before_version+1=after_version`
		args = []any{b.Witness.Environment, b.Request.FlowID, b.FlowVersion}
	}
	rows, err := tx.QueryContext(ctx, q, args...)
	if err != nil {
		return empty, c.Unavailable
	}
	var h receiptHead
	var sealed, digest []byte
	var created, deadline time.Time
	var account, room sql.NullString
	var until sql.NullTime
	found := rows.Next()
	scanned := found && rows.Scan(&h.Environment, &h.ClaimID, &h.Operation, &h.Authorization, &h.Flow, &h.Before, &h.After,
		&h.Pending, &sealed, &created, &deadline, &account, &digest, &until, &room) == nil && !rows.Next()
	if rows.Close() != nil || rows.Err() != nil || !t.live(ctx) {
		return empty, c.Unavailable
	}
	if !found {
		return empty, sql.ErrNoRows
	}
	if !scanned || len(sealed) == 0 || len(sealed) > 131072 || created.IsZero() || !created.Before(deadline) ||
		!prior && created.Before(t.receiptFloor) ||
		!t.sample(ctx, tx) || created.After(t.lastDB) {
		return empty, c.Stale
	}
	raw, err := t.issue.Flows.Open(ctx, h.aad(), sealed)
	defer clear(raw)
	if err != nil || len(raw) == 0 || len(raw) > 65536 || json.Unmarshal(raw, &x) != nil || !t.live(ctx) {
		return empty, c.Unavailable
	}
	canonical, err := json.Marshal(x)
	defer clear(canonical)
	if err != nil || !bytes.Equal(canonical, raw) || x.Format != 1 || !x.Binding.valid() || x.head() != h ||
		!x.Binding.deadline().Equal(deadline) ||
		x.Profile.NewID != b.RegisterID || !token.MatchString(x.PairRef) || !token.MatchString(x.MailRef) ||
		(x.After != h.Before+1 && !(h.Pending && x.After == h.Before)) {
		return empty, c.Stale
	}
	switch x.Step {
	case identity.Pending:
		if x.Room != "" || !x.SessionUntil.IsZero() || account.Valid || digest != nil || until.Valid || room.Valid {
			return empty, c.Stale
		}
	case identity.Done:
		if !token.MatchString(x.Room) || !x.SessionUntil.After(created) || !until.Valid || !x.SessionUntil.Equal(until.Time) ||
			!account.Valid || account.String != x.Binding.RegisterID || !room.Valid || room.String != x.Room ||
			!bytes.Equal(digest, x.Binding.SessionDigest[:]) {
			return empty, c.Stale
		}
	default:
		return empty, c.Stale
	}
	if !prior {
		if x.Binding != b {
			return empty, c.Denied
		}
	} else {
		// A later approval needs its own verified grant and fresh session.
		// The original profile, credential pair, hardware and subject stay pinned.
		old := x.Binding
		if old.Request != b.Request || old.Owner != b.Owner || old.OwnerEpoch != b.OwnerEpoch || old.PhoneIndex != b.PhoneIndex ||
			old.Witness.Installation != b.Witness.Installation || old.Witness.KeyID != b.Witness.KeyID ||
			old.Witness.Certificate != b.Witness.Certificate || old.SessionDigest == b.SessionDigest ||
			old.Witness.AuthorizationID == b.Witness.AuthorizationID || old.Witness.Nonce == b.Witness.Nonce ||
			x.Step != identity.Pending || x.After != b.FlowVersion ||
			x.Profile != t.bound.profile || x.MailRef != t.mail || x.PairRef != t.who.PairRef {
			return empty, c.Stale
		}
	}
	return x, nil
}
func (t *registrationTurn) receipt(ctx context.Context, tx *sql.Tx, g registrationGrant) (identity.Step, error) {
	if g != t.grant || t.fence(ctx, tx, g) != nil {
		return "", c.Denied
	}
	x, err := t.record(ctx, tx, false)
	if err != nil || t.fence(ctx, tx, g) != nil {
		return "", c.Stale
	}
	return x.Step, nil
}

// RegistrationOutcome has no execution capability. The host must verify
// the live original admission and any separate read permission in this tx.
// Only the original result is returned, even after a pending application
// advances. A receipt never constitutes authorization for a new session.
func (l *RegistrationLedger) RegistrationOutcome(ctx context.Context, tx *sql.Tx, b RegistrationBinding, flows identity.FlowVault,
	current func() bool, lock func(context.Context, *sql.Tx) error) (identity.Step, c.Key, error) {
	if l == nil || missingReceiver(ctx) || ctx.Err() != nil || tx == nil || !b.valid() ||
		flows.Open == nil || flows.Environment != b.Witness.Environment || current == nil || lock == nil {
		return "", c.Key{}, c.Denied
	}
	t := l.turn(RegistrationIssue{Binding: b, Flows: flows, Current: current, Lock: lock})
	src := registrationSource{read: t.read, receipt: t.receipt}
	g, err := src.authorize(ctx, b.key())
	if err != nil {
		return "", c.Key{}, c.Denied
	}
	step, err := src.boundReceipt(ctx, tx, g)
	if err != nil || !t.live(ctx) {
		return "", c.Key{}, c.Denied
	}
	var k c.Key
	if step == identity.Done {
		k = c.Key{ID: b.RegisterID, Generation: 1}
	}
	return step, k, nil
}
