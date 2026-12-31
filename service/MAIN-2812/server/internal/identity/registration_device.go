package identity

import (
	"context"
	"database/sql"
	"encoding/base64"
	"time"
)

// RegistrationExecution checks only the canonical shape. Trust still comes
// from the signed issuer, its live fence and Lock on the same transaction.
func (w EntryWitness) RegistrationExecution() bool {
	if w.Action != "register" || w.Receipt || !w.valid() || !entryRef.MatchString(w.Operation) ||
		w.FlowUntil != (time.Time{}) || w.Until != w.ValidUntil || w.ValidUntil.Year() > 9999 {
		return false
	}
	hash, err := base64.RawURLEncoding.Strict().DecodeString(w.Binding)
	return err == nil && len(hash) == 32 && [32]byte(hash) != [32]byte{}
}

// Only the separately signed read authorization, proof, tag and shorter
// deadline may differ. Generic EntryWitness.valid rejects register receipts.
func (w EntryWitness) registrationRead(lookup EntryWitness) bool {
	if !w.RegistrationExecution() || !entryRef.MatchString(lookup.AuthorizationID) ||
		lookup.AuthorizationID == w.AuthorizationID || lookup.Nonce == [32]byte{} || lookup.Nonce == w.Nonce ||
		lookup.RequestTag == [32]byte{} || lookup.RequestTag == w.RequestTag ||
		lookup.ValidUntil.IsZero() || lookup.ValidUntil != flowUTC(lookup.ValidUntil) || lookup.ValidUntil.After(w.ValidUntil) {
		return false
	}
	want := w
	want.Receipt = true
	want.Nonce = lookup.Nonce
	want.AuthorizationID = lookup.AuthorizationID
	want.ValidUntil = lookup.ValidUntil
	want.RequestTag = lookup.RequestTag
	return want == lookup
}

// ConsumeRegistrationReceipt admits exactly one independently verified read.
// The broker holds its signed permit and installation fence through handoff,
// commits once, and rolls back any failure. Never retry an ambiguous insert.
func (w EntryWitness) ConsumeRegistrationReceipt(ctx context.Context, tx *sql.Tx, lookup EntryWitness) (*RegistrationRead, error) {
	if tx == nil || enrollmentOTPNil(ctx) || ctx.Err() != nil {
		return nil, Denied
	}
	if err := w.consumeRegistrationReceipt(ctx, tx, lookup); err != nil {
		return nil, err
	}
	return &RegistrationRead{tx: tx, execution: w, receipt: lookup}, nil
}

// RegistrationRead is minted only after this exact transaction inserts
// the nonce. Start times alone cannot identify an overlapping transaction.
// A committed or rolled back *sql.Tx cannot be reused in database/sql.
type RegistrationRead struct {
	tx                 *sql.Tx
	execution, receipt EntryWitness
}

// Lock revalidates the two immutable admissions without issuing a command.
// The registered broker holds the same transaction until the final read.
func (r *RegistrationRead) Lock(ctx context.Context, tx *sql.Tx) error {
	if r == nil || tx == nil || tx != r.tx || enrollmentOTPNil(ctx) || ctx.Err() != nil ||
		!r.execution.registrationRead(r.receipt) {
		return Denied
	}
	start, err := sampleEntry(ctx, tx)
	if err != nil || !start.before(r.receipt.ValidUntil) {
		return Denied
	}
	return r.execution.lockRegistrationRead(ctx, tx, r.receipt, start, false)
}

func (w EntryWitness) consumeRegistrationReceipt(ctx context.Context, tx *sql.Tx, lookup EntryWitness) error {
	if !w.registrationRead(lookup) {
		return Denied
	}
	start, err := sampleEntry(ctx, tx)
	if err != nil || !start.before(lookup.ValidUntil) {
		return Denied
	}
	phase, err := w.Lock(ctx, tx)
	if err != nil || phase != EntryExternal || !start.before(lookup.ValidUntil) {
		return Denied
	}
	const insert = `INSERT INTO authority.entry_nonce
 (environment,key_id,nonce,mode,authorization_id,claim_id,operation,action,
 device,installation,binding,request_tag,certificate_hash,policy_revision,valid_until)
 SELECT $1,$2,$3,'receipt',$4,$5,$6,'register',$7,$8,$9,$10,$11,$12,$13
 WHERE current_setting('session_replication_role')='origin' AND NOT pg_is_in_recovery()
 ON CONFLICT DO NOTHING`
	result, err := tx.ExecContext(ctx, insert, w.Environment, w.KeyID[:], lookup.Nonce[:], lookup.AuthorizationID,
		w.ClaimID, w.Operation, w.Device, w.Installation, w.Binding, lookup.RequestTag[:], w.Certificate[:], w.PolicyRevision, lookup.ValidUntil)
	if err != nil || enrollmentOTPNil(result) || ctx.Err() != nil {
		return Unavailable
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		return Stale
	}
	return w.lockRegistrationRead(ctx, tx, lookup, start, true)
}

func (w EntryWitness) lockRegistrationRead(ctx context.Context, tx *sql.Tx, lookup EntryWitness, start entrySample, inserted bool) error {
	phase, err := w.Lock(ctx, tx)
	if err != nil || phase != EntryExternal {
		return Denied
	}
	// Lock uses the restricted authority functions. The broker needs no
	// UPDATE rights on nonces and no access to entry_claim or credentials.
	const query = `SELECT n.consumed_at FROM authority.lock_entry_nonce($1,$2,NULL) n
 JOIN authority.lock_entry_nonce($1,$14,NULL) x ON x.environment=n.environment AND x.key_id=n.key_id
 JOIN authority.registration_receipt r ON r.environment=x.environment AND r.authorization_id=x.authorization_id
 WHERE n.environment=$1 AND n.authorization_id=$2 AND n.mode='receipt' AND n.action='register'
 AND n.claim_id=$3 AND n.operation=$4 AND n.binding=$5 AND n.key_id=$6 AND n.nonce=$7
 AND n.request_tag=$8 AND n.certificate_hash=$9 AND n.policy_revision=$10 AND n.device=$11
 AND n.installation=$12 AND n.valid_until=$13 AND n.revoked_at IS NULL
 AND x.authorization_id=$14 AND x.mode='execute' AND x.action='register' AND x.revoked_at IS NULL
 AND r.claim_id=n.claim_id AND r.operation=n.operation AND r.deadline>=n.valid_until
 AND isfinite(x.consumed_at) AND x.consumed_at<=r.created AND r.created<=n.consumed_at
 AND n.consumed_at>=transaction_timestamp() AND n.consumed_at<n.valid_until
 AND current_setting('session_replication_role')='origin' AND NOT pg_is_in_recovery()`
	var consumed time.Time
	if tx.QueryRowContext(ctx, query, w.Environment, lookup.AuthorizationID, w.ClaimID, w.Operation, w.Binding, w.KeyID[:],
		lookup.Nonce[:], lookup.RequestTag[:], w.Certificate[:], w.PolicyRevision, w.Device, w.Installation,
		lookup.ValidUntil, w.AuthorizationID).Scan(&consumed) != nil || consumed.IsZero() || ctx.Err() != nil {
		return Denied
	}
	end, err := sampleEntry(ctx, tx)
	if err != nil || inserted && consumed.Before(start.db) || !inserted && consumed.After(start.db) ||
		end.db.Before(consumed) || end.db.Before(start.db) || end.started.UTC().Before(start.started.UTC()) ||
		!start.before(lookup.ValidUntil) || !end.before(lookup.ValidUntil) || ctx.Err() != nil {
		return Expired
	}
	return nil
}
