package identity

import (
	"context"
	"database/sql"
	"encoding/json"
	"maps"
	"strings"
	"sync/atomic"
	"time"
)

// ControlRevisionDDL is offline DDL after EntryClaimDDL. Keep one head per
// installation, including after account changes, restarts and revocation.
// Never delete/reseed it or reuse a superseded installation. All unlock and
// refreshLocked writers must adopt the same transaction before installation.
const ControlRevisionDDL = `CREATE TABLE authority.control_revision (
 environment text NOT NULL CHECK(environment='staging'),
 device text NOT NULL CHECK(device ~ '^[A-Za-z0-9_-]{1,96}$'),
 installation text NOT NULL CHECK(installation ~ '^[A-Za-z0-9_-]{1,96}$'),
 revision bigint NOT NULL CHECK(revision BETWEEN 2 AND 9007199254740991),
 claim_id text NOT NULL, action text NOT NULL CHECK(action IN ('unlock','refreshLocked')),
 binding text NOT NULL, until_at timestamptz NOT NULL CHECK(isfinite(until_at)),
 reply bytea CHECK(octet_length(reply) BETWEEN 2 AND 2048),
 PRIMARY KEY(environment,device,installation),
 UNIQUE(environment,claim_id),
 FOREIGN KEY(environment,claim_id) REFERENCES authority.entry_claim
);
-- Both sides must be complete at commit, including the reservation made
-- before proof classification. A different claim cannot close this turn.
CREATE FUNCTION authority.control_complete() RETURNS trigger
 LANGUAGE plpgsql SET search_path=pg_catalog AS $body$
BEGIN
 -- Both triggers are unconditional. Filter unrelated claims only in the
 -- pinned function, never in a mutable WHEN predicate.
 IF TG_TABLE_NAME='entry_claim' AND NEW.action NOT IN ('unlock','refreshLocked') THEN
  RETURN NULL;
 END IF;
 IF NOT EXISTS (
  SELECT FROM authority.control_revision c JOIN authority.entry_claim a
   USING(environment,claim_id,action,device,installation,binding,until_at)
  WHERE c.environment=NEW.environment AND c.claim_id=NEW.claim_id
   AND c.device=NEW.device AND c.installation=NEW.installation
   AND c.action=NEW.action AND c.binding=NEW.binding AND c.until_at=NEW.until_at
   AND current_setting('transaction_isolation')='serializable'
   AND a.admitted_tx=pg_current_xact_id() AND NOT a.denied AND a.issue_ref IS NULL
   AND a.finalized_at>=a.admitted_at AND a.finalized_at<=clock_timestamp()
   AND a.until_at>clock_timestamp() AND c.reply=a.reply
   AND (convert_from(a.reply,'UTF8')::jsonb->'control_revision')=to_jsonb(c.revision)
   AND ((convert_from(a.reply,'UTF8')::jsonb->>'state')<>'timed'
    OR (convert_from(a.reply,'UTF8')::jsonb->>'locked_until')::bigint>extract(epoch FROM clock_timestamp())*1000)
 ) THEN
  RAISE EXCEPTION 'incomplete control transition';
 END IF;
 RETURN NULL;
END;
$body$;
CREATE CONSTRAINT TRIGGER control_complete AFTER INSERT OR UPDATE ON authority.control_revision
 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION authority.control_complete();
CREATE CONSTRAINT TRIGGER control_claim_complete AFTER INSERT OR UPDATE ON authority.entry_claim
 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
 EXECUTE FUNCTION authority.control_complete();
REVOKE ALL ON FUNCTION authority.control_complete() FROM PUBLIC;
REVOKE ALL ON TABLE authority.control_revision FROM PUBLIC;`

// ControlTurn belongs to the serializable caller that inserted the claim.
// Only Finish may publish its reserved successor. Roll back on any error.
type ControlTurn struct {
	tx    *sql.Tx
	grant EntryGrant
	next  uint64
	used  atomic.Bool
}

func (g EntryGrant) validControl(previous uint64) bool {
	return g.Environment == "staging" && (g.Action == "unlock" || g.Action == "refreshLocked") &&
		previous > 0 && previous < maxEntryNumber && g.valid()
}

// LockControlRevision follows Claim and the authority locks in Revalidate,
// before acquiring a PIN proof or rotating a handle. Admission must bind
// previous to the signed installation decision in Binding and revalidate it
// under those locks, including on bootstrap. A wire value alone is insufficient.
func (g EntryGrant) LockControlRevision(ctx context.Context, tx *sql.Tx, previous uint64) (*ControlTurn, error) {
	if !g.validControl(previous) || RequireControlDeadline(ctx, tx) != nil {
		return nil, Denied
	}
	start, err := g.authorized(ctx, tx, g.deadline())
	if err != nil {
		return nil, err
	}
	// Lock the exact still-pending claim first. The unique key serializes
	// first use and subsequent compare-and-swap operations across both actions.
	// Only unlock may consume the absent-head sentinel 1. Never use an
	// authenticated counter alone to recreate a missing installation head.
	const reserve = `WITH pending AS MATERIALIZED (
 SELECT environment,device,installation,claim_id,action,binding,until_at
 FROM authority.entry_claim
 WHERE environment=$1 AND claim_id=$2 AND action=$3 AND device=$4 AND installation=$5
 AND binding=$6 AND until_at=$7 AND admitted_tx=pg_current_xact_id()
 AND admitted_at<=clock_timestamp() AND until_at>clock_timestamp()
 AND NOT denied AND finalized_at IS NULL AND reply IS NULL AND issue_ref IS NULL FOR UPDATE
), head AS MATERIALIZED (
 SELECT h.* FROM authority.control_revision h JOIN pending p
 USING(environment,device,installation) FOR UPDATE OF h
)
INSERT INTO authority.control_revision AS c
 (environment,device,installation,claim_id,action,binding,until_at,revision)
 SELECT environment,device,installation,claim_id,action,binding,until_at,$8::bigint+1 FROM pending
 WHERE until_at>clock_timestamp() AND (
  (action='unlock' AND $8::bigint=1 AND NOT EXISTS(SELECT FROM head))
  OR EXISTS(SELECT FROM head h JOIN authority.entry_claim a
    USING(environment,claim_id,action,device,installation,binding,until_at)
    WHERE h.revision=$8 AND h.claim_id<>$2 AND a.admitted_tx<>pg_current_xact_id()
      AND NOT a.denied AND a.issue_ref IS NULL AND a.reply=h.reply
      AND a.finalized_at BETWEEN a.admitted_at AND clock_timestamp() AND a.finalized_at<a.until_at
      AND (convert_from(a.reply,'UTF8')::jsonb->'control_revision')=to_jsonb(h.revision)))
 ON CONFLICT (environment,device,installation) DO UPDATE
 SET claim_id=EXCLUDED.claim_id,action=EXCLUDED.action,binding=EXCLUDED.binding,
 until_at=EXCLUDED.until_at,revision=EXCLUDED.revision,reply=NULL
 WHERE c.revision=$8 AND c.claim_id<>EXCLUDED.claim_id AND c.reply IS NOT NULL
 RETURNING revision`
	t := &ControlTurn{tx: tx, grant: g}
	err = tx.QueryRowContext(ctx, reserve, g.Environment, g.ClaimID, g.Action, g.Device,
		g.Installation, g.Binding, g.deadline(), previous).Scan(&t.next)
	if err == sql.ErrNoRows {
		return nil, Stale
	}
	if err != nil || t.next != previous+1 || ctx.Err() != nil {
		return nil, Unavailable
	}
	end, err := g.authorized(ctx, tx, g.deadline())
	if err != nil {
		return nil, err
	}
	if end.db.Before(start.db) || !start.before(g.deadline()) {
		return nil, Expired
	}
	return t, nil
}

func (t *ControlTurn) Next() uint64 {
	if t == nil {
		return 0
	}
	return t.next
}

// Finish binds the exact canonical scalar reply to the reserved revision.
// The claim CAS and the head CAS must both affect one row in this transaction.
func (t *ControlTurn) Finish(ctx context.Context, tx *sql.Tx, reply map[string]any) (int64, error) {
	if t == nil || !t.used.CompareAndSwap(false, true) || tx == nil || tx != t.tx ||
		t.next < 2 || t.next > maxEntryNumber || reply["control_revision"] != int64(t.next) {
		return 0, Denied
	}
	g := t.grant
	reply = maps.Clone(reply)
	if !validEntryReply(g.Action, reply) {
		return 0, Denied
	}
	data, err := json.Marshal(reply)
	if err != nil {
		return 0, Unavailable
	}
	until := g.cutoff(reply, time.Time{})
	start, err := g.authorized(ctx, tx, until)
	if err != nil {
		return 0, err
	}
	// Stage the exact image while the claim is pending. EntryGrant.Finish
	// performs the last write so EntryFinal revalidation sees both images.
	const finish = `UPDATE authority.control_revision c SET reply=$9
 FROM authority.entry_claim a
 WHERE c.environment=$1 AND c.claim_id=$2 AND c.action=$3 AND c.device=$4
 AND c.installation=$5 AND c.binding=$6 AND c.until_at=$7 AND c.revision=$8 AND c.reply IS NULL
 AND (a.environment,a.claim_id,a.action,a.device,a.installation,a.binding,a.until_at)=
 (c.environment,c.claim_id,c.action,c.device,c.installation,c.binding,c.until_at)
 AND a.admitted_tx=pg_current_xact_id() AND NOT a.denied AND a.issue_ref IS NULL
 AND a.admitted_at<=clock_timestamp() AND a.finalized_at IS NULL AND a.reply IS NULL
 AND a.until_at>clock_timestamp() AND clock_timestamp()<$10::timestamptz RETURNING c.revision`
	var revision uint64
	err = tx.QueryRowContext(ctx, finish, g.Environment, g.ClaimID, g.Action, g.Device, g.Installation,
		g.Binding, g.deadline(), t.next, data, until).Scan(&revision)
	if err == sql.ErrNoRows {
		return 0, Stale
	}
	if err != nil || revision != t.next || ctx.Err() != nil {
		return 0, Unavailable
	}
	n, err := g.Finish(ctx, tx, reply, false)
	if err != nil {
		return 0, err
	}
	if n != 1 || !start.before(until) || ctx.Err() != nil || RequireControlDeadline(ctx, tx) != nil {
		return 0, Unavailable
	}
	return n, nil
}

// CheckControlReceipt supplements the normal signed revalidation under the
// same transaction. Call only after locking the grant and active installation.
// It never advances a counter or grants permission on its own.
func (g EntryGrant) CheckControlReceipt(ctx context.Context, tx *sql.Tx, previous uint64) error {
	if !g.validControl(previous) {
		return Denied
	}
	if _, err := entryNow(ctx, tx); err != nil {
		return err
	}
	const q = `SELECT c.revision FROM authority.entry_claim a JOIN authority.control_revision c
 USING(environment,claim_id,action,device,installation,binding,until_at)
 WHERE a.environment=$1 AND a.claim_id=$2 AND a.action=$3 AND a.device=$4
 AND a.installation=$5 AND a.binding=$6 AND a.until_at=$7
 AND NOT a.denied AND a.issue_ref IS NULL AND a.reply=c.reply
 AND a.finalized_at>=a.admitted_at AND a.finalized_at<=clock_timestamp()
 AND a.until_at>clock_timestamp() FOR SHARE OF a,c`
	var revision uint64
	err := tx.QueryRowContext(ctx, q, g.Environment, g.ClaimID, g.Action, g.Device, g.Installation,
		g.Binding, g.deadline()).Scan(&revision)
	if err == sql.ErrNoRows || err == nil && revision != previous+1 {
		return Stale
	}
	if err != nil || ctx.Err() != nil {
		return Unavailable
	}
	return nil
}

// ReadControl keeps the latest-successor check inside EntryGrant.Read's
// serializable primary read, including the final authorization before commit.
func (g EntryGrant) ReadControl(ctx context.Context, db *sql.DB, previous uint64) (map[string]any, error) {
	if !g.validControl(previous) {
		return nil, Denied
	}
	original := g
	g.Revalidate = func(ctx context.Context, tx *sql.Tx) error {
		if err := original.Revalidate(ctx, tx); err != nil {
			return err
		}
		return original.CheckControlReceipt(ctx, tx, previous)
	}
	reply, err := g.Read(ctx, db)
	if err != nil {
		return nil, err
	}
	if reply["control_revision"] != int64(previous+1) {
		return nil, Stale
	}
	return reply, nil
}

// RequireControlDeadline enforces the exact two unconditional, deferred
// constraint triggers in the offline staging schema. Old conditional
// installations need an owner migration before the first writer starts.
// Both authorities are already held by Claim and LockControlRevision.
func RequireControlDeadline(ctx context.Context, tx *sql.Tx) error {
	if tx == nil || ctx == nil || ctx.Err() != nil {
		return Unavailable
	}
	_, rest, found := strings.Cut(ControlRevisionDDL, "$body$")
	body, _, closed := strings.Cut(rest, "$body$")
	if !found || !closed || body == "" {
		return Unavailable
	}
	const q = `SELECT current_setting('session_replication_role')='origin'
 AND current_setting('transaction_isolation')='serializable' AND NOT pg_is_in_recovery()
 AND (SELECT count(*)=2 FROM pg_catalog.pg_trigger AS t
 JOIN pg_catalog.pg_proc AS f ON f.oid=t.tgfoid
 JOIN pg_catalog.pg_language AS l ON l.oid=f.prolang
 WHERE ((t.tgrelid='authority.control_revision'::regclass AND t.tgname='control_complete') OR
 (t.tgrelid='authority.entry_claim'::regclass AND t.tgname='control_claim_complete'))
 AND f.oid='authority.control_complete()'::regprocedure
 AND f.prosrc=$1 AND l.lanname='plpgsql' AND NOT f.prosecdef
 AND f.proconfig=ARRAY['search_path=pg_catalog']::text[]
 AND f.prorettype='pg_catalog.trigger'::regtype AND f.provolatile='v'
 AND t.tgtype=21 AND t.tgqual IS NULL AND t.tgnargs=0 AND t.tgattr=''::int2vector
 AND t.tgconstraint<>0 AND NOT t.tgisinternal
 AND t.tgdeferrable AND t.tginitdeferred AND t.tgenabled IN ('O','A'))`
	var ok bool
	if tx.QueryRowContext(ctx, q, body).Scan(&ok) != nil || !ok || ctx.Err() != nil {
		return Unavailable
	}
	if _, err := tx.ExecContext(ctx, `SET CONSTRAINTS authority.control_complete, authority.control_claim_complete DEFERRED`); err != nil || ctx.Err() != nil {
		return Unavailable
	}
	return nil
}
