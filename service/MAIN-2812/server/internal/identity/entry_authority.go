package identity

import (
	"context"
	"database/sql"
	"time"
)

// EntryWitness contains no bearer, phone, secret proof, ticket or request.
// Binding ties the original signed operation to its one canonical journal.
// Receipt turns consume their own independent nonce without changing it.
type EntryWitness struct {
	RestartRead                                                                             string
	ControlRevision                                                                         uint64
	Environment, AuthorizationID, ClaimID, Operation, Action, Device, Installation, Binding string
	KeyID, Nonce, RequestTag, Certificate                                                   [32]byte
	PolicyRevision                                                                          uint64
	Until, ValidUntil, FlowUntil                                                            time.Time
	Receipt                                                                                 bool
}

type EntryPhase uint8

const (
	EntryBefore EntryPhase = iota + 1
	EntryClaimed
	EntryFinal
	EntryRejected
	EntryExternal
)

func (w EntryWitness) mode() string {
	if w.Receipt {
		return "receipt"
	}
	if w.RestartRead != "" {
		return w.RestartRead
	}
	return "execute"
}

func (w EntryWitness) valid() bool {
	switch w.Action {
	case "restart":
		if w.Receipt || (w.RestartRead != "inspect" && w.RestartRead != "recover") {
			return false
		}
	case "restartAccount":
		if w.Receipt || (w.RestartRead != "" && w.RestartRead != "recover") {
			return false
		}
	default:
		if w.RestartRead != "" {
			return false
		}
	}
	switch w.Action {
	case "unlock", "refreshLocked":
		if w.ControlRevision == 0 || w.ControlRevision >= maxEntryNumber {
			return false
		}
	case "register", "restart", "restartAccount":
		if w.Receipt || w.ControlRevision != 0 {
			return false
		}
	case "startAuth", "cancelAuth", "sendOTP", "checkOTP", "beginEdit", "changeIdentity", "createQR", "approveQR", "claimQR":
		if w.ControlRevision != 0 || w.Action == "beginEdit" && !entryRef.MatchString(w.Operation) {
			return false
		}
	default:
		return false
	}
	if !w.Receipt && !w.ValidUntil.Equal(w.Until) {
		return false
	}
	if (EntryGrant{Action: w.Action}).requiresFlowDeadline() {
		if w.FlowUntil.IsZero() || w.FlowUntil != flowUTC(w.FlowUntil) || w.Until.After(w.FlowUntil) {
			return false
		}
	} else if !w.FlowUntil.IsZero() {
		return false
	}
	if w.Environment != "staging" || w.Operation == "" || len(w.Operation) > 256 || w.Operation == w.ClaimID ||
		w.PolicyRevision == 0 || w.PolicyRevision > maxEntryNumber || w.KeyID == [32]byte{} || w.Nonce == [32]byte{} ||
		w.RequestTag == [32]byte{} || w.Certificate == [32]byte{} || w.Until.IsZero() || w.ValidUntil.IsZero() ||
		w.Until != flowUTC(w.Until) || w.ValidUntil != flowUTC(w.ValidUntil) || w.ValidUntil.After(w.Until) || len(w.Binding) != 43 {
		return false
	}
	for _, v := range []string{w.AuthorizationID, w.ClaimID, w.Device, w.Installation, w.Binding} {
		if !entryRef.MatchString(v) {
			return false
		}
	}
	for i := range len(w.Operation) {
		if w.Operation[i] < 0x21 || w.Operation[i] > 0x7e || w.Operation[i] == ',' {
			return false
		}
	}
	return true
}

// Consume inserts the replay tombstone in the admission transaction. An
// ambiguous commit must be reconciled independently. Never retry the insert.
func (w EntryWitness) Consume(ctx context.Context, tx *sql.Tx) error {
	if !w.valid() {
		return Denied
	}
	start, err := sampleEntry(ctx, tx)
	if err != nil {
		return err
	}
	if !start.before(w.ValidUntil) {
		return Expired
	}
	const q = `INSERT INTO authority.entry_nonce
 (environment,key_id,nonce,mode,authorization_id,claim_id,operation,action,
 device,installation,binding,request_tag,certificate_hash,policy_revision,valid_until)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)
 ON CONFLICT DO NOTHING`
	result, err := tx.ExecContext(ctx, q, w.Environment, w.KeyID[:], w.Nonce[:], w.mode(), w.AuthorizationID, w.ClaimID,
		w.Operation, w.Action, w.Device, w.Installation, w.Binding, w.RequestTag[:], w.Certificate[:], w.PolicyRevision, w.ValidUntil)
	if err != nil || enrollmentOTPNil(result) || ctx.Err() != nil {
		return Unavailable
	}
	n, err := result.RowsAffected()
	if err != nil {
		return Unavailable
	}
	if n != 1 {
		return Stale
	}
	// The admission transaction must roll back any failed consumption.
	// Confirm the original row, purpose and installation after uniqueness waits.
	phase, err := w.Lock(ctx, tx)
	if err != nil {
		return err
	}
	if w.Receipt && phase != EntryFinal || !w.Receipt && phase != EntryBefore && phase != EntryExternal {
		return Stale
	}
	if ctx.Err() != nil || !start.before(w.ValidUntil) {
		return Expired
	}
	return nil
}

// Lock rechecks the original and, for a receipt, the independently admitted
// lookup. D1 control is always acquired before the installation and claim.
func (w EntryWitness) Lock(ctx context.Context, tx *sql.Tx) (EntryPhase, error) {
	if !w.valid() {
		return 0, Denied
	}
	start, err := sampleEntry(ctx, tx)
	if err != nil {
		return 0, err
	}
	if !start.before(w.ValidUntil) {
		return 0, Expired
	}
	finish := func(phase EntryPhase) (EntryPhase, error) {
		end, err := sampleEntry(ctx, tx)
		if err != nil {
			return 0, err
		}
		if ctx.Err() != nil || end.db.Before(start.db) || !end.before(w.ValidUntil) || !start.before(w.ValidUntil) {
			return 0, Expired
		}
		return phase, nil
	}
	var revision uint64
	if tx.QueryRowContext(ctx, `SELECT revision FROM d1.control WHERE singleton AND environment=$1 FOR SHARE`,
		w.Environment).Scan(&revision) != nil || revision != w.PolicyRevision {
		return 0, Stale
	}
	const q = `SELECT 1 FROM authority.lock_entry_key($1,$2) k JOIN authority.lock_entry_nonce($1,$5,NULL) n
 ON (n.environment,n.key_id)=(k.environment,k.key_id)
 WHERE k.environment=$1 AND k.key_id=$2 AND n.nonce=$3 AND n.mode=$4
 AND n.authorization_id=$5 AND n.claim_id=$6 AND n.operation=$7 AND n.action=$8
 AND n.device=$9 AND n.installation=$10 AND n.binding=$11 AND n.request_tag=$12
 AND n.certificate_hash=$13 AND n.policy_revision=$14 AND n.valid_until=$15
 AND k.device=n.device AND k.installation=n.installation AND k.certificate_hash=n.certificate_hash
 AND k.revoked_at IS NULL AND k.not_before<=clock_timestamp() AND k.not_after>=n.valid_until
 AND n.consumed_at<=clock_timestamp() AND n.valid_until>clock_timestamp()
 AND n.revoked_at IS NULL`
	var one int
	if tx.QueryRowContext(ctx, q, w.Environment, w.KeyID[:], w.Nonce[:], w.mode(), w.AuthorizationID, w.ClaimID,
		w.Operation, w.Action, w.Device, w.Installation, w.Binding, w.RequestTag[:], w.Certificate[:], w.PolicyRevision, w.ValidUntil).Scan(&one) != nil || one != 1 {
		return 0, Denied
	}
	if w.Receipt {
		const original = `SELECT 1 FROM authority.lock_entry_nonce($1,NULL,$3) n WHERE environment=$1 AND claim_id=$2
  AND operation=$3 AND action=$4 AND binding=$5 AND key_id=$6 AND device=$7 AND installation=$8
  AND certificate_hash=$9 AND policy_revision=$10 AND mode='execute' AND valid_until=$11
  AND n.revoked_at IS NULL AND n.consumed_at<=clock_timestamp() AND n.valid_until>clock_timestamp()`
		if tx.QueryRowContext(ctx, original, w.Environment, w.ClaimID, w.Operation, w.Action, w.Binding, w.KeyID[:], w.Device,
			w.Installation, w.Certificate[:], w.PolicyRevision, w.Until).Scan(&one) != nil {
			return 0, Denied
		}
	}
	switch w.Action {
	case "register", "restart", "restartAccount":
		if w.Receipt {
			return 0, Denied
		}
		return finish(EntryExternal)
	}
	const claim = `SELECT action,device,installation,binding,until_at,finalized_at,denied
 FROM authority.entry_claim WHERE environment=$1 AND claim_id=$2 FOR SHARE`
	var action, device, installation, binding string
	var until time.Time
	var final sql.NullTime
	var denied bool
	err = tx.QueryRowContext(ctx, claim, w.Environment, w.ClaimID).Scan(&action, &device, &installation, &binding, &until, &final, &denied)
	if err == sql.ErrNoRows && !w.Receipt {
		return finish(EntryBefore)
	}
	if err != nil || action != w.Action || device != w.Device || installation != w.Installation || binding != w.Binding || !until.Equal(w.Until) {
		return 0, Denied
	}
	if final.Valid {
		if final.Time.IsZero() || !final.Time.Before(w.Until) || w.Receipt && denied {
			return 0, Denied
		}
		if denied {
			return finish(EntryRejected)
		}
		return finish(EntryFinal)
	}
	if w.Receipt || denied {
		return 0, Denied
	}
	return finish(EntryClaimed)
}

type EntryLock func(context.Context, *sql.Tx, EntryPhase) error

// ManagedGrant is for one exact HTTP execution. A receipt-only caller gets
// no writable EntryGrant and cannot claim, finish or stage a provider call.
func (w EntryWitness) ManagedGrant(current func() bool, locked EntryLock) (EntryGrant, error) {
	if w.Receipt {
		return EntryGrant{}, Denied
	}
	return w.grant(current, locked)
}

func (w EntryWitness) grant(current func() bool, locked EntryLock) (EntryGrant, error) {
	if !w.valid() || current == nil || locked == nil || !current() {
		return EntryGrant{}, Denied
	}
	g := EntryGrant{Environment: w.Environment, ClaimID: w.ClaimID, Binding: w.Binding, Operation: w.Operation,
		Action: w.Action, Device: w.Device, Installation: w.Installation, Until: w.Until, FlowUntil: w.FlowUntil}
	g.Revalidate = func(ctx context.Context, tx *sql.Tx) error {
		if !current() {
			return Denied
		}
		phase, err := w.Lock(ctx, tx)
		if err != nil || phase == EntryExternal || w.Receipt && phase != EntryFinal || !current() {
			return Denied
		}
		if err = locked(ctx, tx, phase); err != nil || !current() {
			return Denied
		}
		at, err := sampleEntry(ctx, tx)
		if err != nil || !current() || ctx.Err() != nil || !at.before(w.ValidUntil) {
			return Expired
		}
		return nil
	}
	if !g.valid() {
		return EntryGrant{}, Denied
	}
	return g, nil
}

func (w EntryWitness) ReadOnly(ctx context.Context, db *sql.DB, current func() bool, locked EntryLock) (map[string]any, error) {
	if !w.Receipt {
		return nil, Denied
	}
	g, err := w.grant(current, locked)
	if err != nil {
		return nil, err
	}
	// The lookup nonce often expires before the original operation.
	// Its own database horizon must cover both the commit wait and the
	// synchronous owner fence. Never infer DB liveness from a slow host clock.
	verify := g.Revalidate
	var first, last entrySample
	g.Revalidate = func(ctx context.Context, tx *sql.Tx) error {
		start, err := sampleEntry(ctx, tx)
		if err != nil {
			return err
		}
		if !start.before(w.ValidUntil) {
			return Expired
		}
		if first.db.IsZero() {
			first = start
		}
		if start.db.Before(last.db) || !first.before(w.ValidUntil) {
			return Expired
		}
		if err = verify(ctx, tx); err != nil {
			return err
		}
		end, err := sampleEntry(ctx, tx)
		if err != nil {
			return err
		}
		if end.db.Before(start.db) || !end.before(w.ValidUntil) || !first.before(w.ValidUntil) {
			return Expired
		}
		last = end
		return nil
	}
	var result map[string]any
	if w.ControlRevision != 0 {
		result, err = g.ReadControl(ctx, db, w.ControlRevision)
	} else {
		result, err = g.Read(ctx, db)
	}
	if err != nil || first.db.IsZero() || last.db.IsZero() || !current() || ctx.Err() != nil {
		return nil, Denied
	}
	cutoff := g.cutoff(result, w.ValidUntil)
	if !first.before(cutoff) || !last.before(cutoff) {
		return nil, Expired
	}
	return result, nil
}
