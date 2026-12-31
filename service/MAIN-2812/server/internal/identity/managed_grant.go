package identity

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"time"
)

// ManagedFlow binds the independently approved pre-state. Row adapters
// validate the full transition. This check permits the one-step post-state
// only after the same operation has acquired its irreversible claim.
type ManagedFlow struct {
	Request                             Request
	Owner                               Owner
	Version                             uint64
	Challenge                           Binding
	IssueOperation                      string
	QRBinding, Decision                 string
	TargetSessionDigest, ApproverDigest [32]byte
}

func (f ManagedFlow) Check(ctx context.Context, tx *sql.Tx, w EntryWitness, phase EntryPhase, v FlowVault) error {
	if !w.valid() || v.Environment != w.Environment || f.Version > maxEntryNumber {
		return Denied
	}
	r, b := f.Request, f.Challenge
	if !entryRef.MatchString(r.FlowID) || r.Until.IsZero() || r.Until != flowUTC(r.Until) {
		return Denied
	}
	if (EntryGrant{Action: w.Action}).requiresFlowDeadline() && w.FlowUntil != r.Until {
		return Denied
	}
	if w.Action != "cancelAuth" {
		at, err := entryNow(ctx, tx)
		if err != nil || !at.Before(r.Until) {
			return Expired
		}
	}
	actual, n, err := v.Load(ctx, tx, r.FlowID)
	if err != nil {
		return err
	}
	changed := n != f.Version
	if changed && (phase == EntryBefore || n != f.Version+1) {
		return Stale
	}
	if phase == EntryFinal && (w.Action == "createQR" || w.Action == "approveQR" || w.Action == "claimQR") {
		if err := f.checkLink(ctx, tx, w, v); err != nil {
			return err
		}
	}
	switch w.Action {
	case "createQR", "approveQR":
		if n != 0 || f.Version != 0 {
			return Stale
		}
		return nil
	case "startAuth", "beginEdit", "claimQR":
		if f.Version != 0 || phase == EntryFinal && n != 1 {
			return Stale
		}
	case "unlock":
		// Failed PIN attempts need not advance the flow.
		if f.Version == 0 {
			return Stale
		}
	case "register":
		if f.Version == 0 || phase != EntryExternal {
			return Stale
		}
	default:
		if f.Version == 0 || (phase == EntryFinal || phase == EntryRejected) && !changed {
			return Stale
		}
	}
	if n != 0 {
		if actual.step == Cancelled {
			if w.Action != "cancelAuth" || !changed {
				return Denied
			}
		} else if actual.req != r || actual.owner != f.Owner || !actual.MatchesDevice(r.Device, r.Platform) {
			return Stale
		}
	}
	if changed && (w.Action == "cancelAuth" && actual.step != Cancelled ||
		w.Action == "changeIdentity" && actual.step != Done) {
		return Stale
	}
	if !changed && n != 0 && (actual.step == Done || actual.step == Cancelled) {
		return Stale
	}
	switch w.Action {
	case "startAuth":
		at, err := entryNow(ctx, tx)
		if err != nil || r.Device != w.Device || !entryRef.MatchString(r.PhoneRef) {
			return Denied
		}
		first, err := Start(at, r, f.Owner)
		if err != nil {
			return Denied
		}
		// Start does not dispatch by default. An issuer may additionally
		// authorize the first registration SMS; silence cannot hide an issue.
		if b == (Binding{}) && f.IssueOperation == "" {
			if changed && actual != first {
				return Denied
			}
			var unused bool
			const clean = `SELECT NOT EXISTS(SELECT FROM otp.challenge WHERE environment=$1 AND (issue_op=$2 OR flow_id=$4))
      AND NOT EXISTS(SELECT FROM authority.entry_claim WHERE environment=$1 AND claim_id=$3 AND issue_ref IS NOT NULL)`
			if tx.QueryRowContext(ctx, clean, w.Environment, w.Operation, w.ClaimID, r.FlowID).Scan(&unused) != nil || !unused || ctx.Err() != nil {
				return Denied
			}
			return nil
		}
		if first.step != SMS || (r.Purpose != Signup && r.Purpose != Replace) || b.Channel != SMS || b.DestinationRef != r.PhoneRef ||
			changed && (actual.step != SMS || actual.dest != r.PhoneRef || actual.sends != 1) {
			return Denied
		}
		fallthrough
	case "sendOTP", "checkOTP", "beginEdit":
		if b.Device != w.Device || r.Device != b.Device || b.FlowID != r.FlowID || r.Purpose != b.Purpose ||
			!entryRef.MatchString(b.ChallengeID) || !entryRef.MatchString(b.DestinationRef) || !entryRef.MatchString(f.IssueOperation) {
			return Denied
		}
		if w.Action == "checkOTP" {
			if f.IssueOperation == w.Operation || !changed && (actual.step != b.Channel || actual.otp.binding != b ||
				actual.otp.left < 1 || actual.dest != b.DestinationRef) {
				return Denied
			}
		} else if f.IssueOperation != w.Operation || changed && actual.otp.binding != b {
			return Denied
		}
		return f.checkIssue(ctx, tx, w, phase, changed, actual)
	}
	return nil
}

// A QR receipt must still be the head of this precise link. In particular,
// a later approval or claim cannot revive an earlier QR decision.
func (f ManagedFlow) checkLink(ctx context.Context, tx *sql.Tx, w EntryWitness, v FlowVault) error {
	r := f.Request
	if r.Purpose != Link || !r.Platform.Desktop() || f.QRBinding == "" || f.TargetSessionDigest == [32]byte{} || v.Open == nil {
		return Denied
	}
	version, state := 1, "created"
	switch w.Action {
	case "createQR":
		if f.Owner != (Owner{}) || w.Device != r.Device || f.Decision != "" {
			return Denied
		}
	case "approveQR":
		if w.Device == r.Device || !f.Owner.valid() || f.Decision != "approve" && f.Decision != "reject" {
			return Denied
		}
		version, state = 2, "approved"
		if f.Decision == "reject" {
			state = "rejected"
		}
	case "claimQR":
		if w.Device != r.Device || !f.Owner.valid() || f.Decision != "" {
			return Denied
		}
		version, state = 3, "claimed"
	default:
		return Denied
	}
	const q = `SELECT sealed FROM authority.link_request
 WHERE environment=$1 AND flow_id=$2 AND claim_id=$3 AND version=$4 AND state=$5
 AND until_at=$6 AND until_at>clock_timestamp() FOR SHARE`
	var sealed []byte
	if tx.QueryRowContext(ctx, q, w.Environment, r.FlowID, w.ClaimID, version, state, r.Until).Scan(&sealed) != nil ||
		len(sealed) == 0 || len(sealed) > 131072 {
		return Stale
	}
	prior := linkTurn{grant: EntryGrant{Environment: w.Environment}, locked: LockedLink{Challenge: r.FlowID}}
	input := bytes.Clone(sealed)
	defer clear(input)
	raw, err := v.Open(ctx, prior.aad(version, state, w.ClaimID), input)
	defer clear(raw)
	var got linkRecord
	if err != nil || len(raw) == 0 || len(raw) > 65536 || bytes.Equal(raw, sealed) || json.Unmarshal(raw, &got) != nil || ctx.Err() != nil {
		return Denied
	}
	canonical, err := json.Marshal(got)
	defer clear(canonical)
	if err != nil || !bytes.Equal(raw, canonical) || got.Request != r || got.Binding != f.QRBinding || got.TargetSession == "" ||
		sha256.Sum256([]byte(got.TargetSession)) != f.TargetSessionDigest || got.Decided != (version >= 2) ||
		got.Used != (state == "rejected" || state == "claimed") {
		return Stale
	}
	if state == "approved" || state == "claimed" {
		if got.Owner != f.Owner || got.Approver == "" || got.Approver == got.TargetSession || sha256.Sum256([]byte(got.Approver)) != f.ApproverDigest {
			return Denied
		}
	} else if got.Owner != (Owner{}) || got.Approver != "" {
		return Denied
	}
	return nil
}

// At verification, require the canonical issuing operation on the exact
// committed challenge. A failed attempt can leave it ready. Never treat
// the checking operation or the entry claim as the issuing operation.
func (f ManagedFlow) checkIssue(ctx context.Context, tx *sql.Tx, w EntryWitness, phase EntryPhase, changed bool, actual Flow) error {
	b := f.Challenge
	const q = `SELECT flow_id,device,destination_ref,purpose,channel,issue_op,state,expires_at,retry_at
 FROM otp.challenge WHERE environment=$1 AND challenge_id=$2 AND expires_at>clock_timestamp() FOR SHARE`
	var found Binding
	found.ChallengeID = b.ChallengeID
	var issued, state string
	var expires, retry time.Time
	err := tx.QueryRowContext(ctx, q, w.Environment, b.ChallengeID).Scan(&found.FlowID, &found.Device, &found.DestinationRef,
		&found.Purpose, &found.Channel, &issued, &state, &expires, &retry)
	if err == sql.ErrNoRows && w.Action != "checkOTP" && !changed && phase != EntryFinal {
		return nil
	}
	if err != nil || found != b || issued != f.IssueOperation {
		return Denied
	}
	if w.Action != "checkOTP" {
		if phase == EntryBefore || changed && (!expires.Equal(actual.otp.expires) || !retry.Equal(actual.otp.retry)) || state != "queued" && state != "sending" && state != "ready" {
			return Stale
		}
		if phase == EntryFinal {
			const final = `SELECT 1 FROM authority.entry_claim a JOIN otp.challenge c
        ON a.environment=c.environment AND a.issue_ref=c.challenge_id
        WHERE a.environment=$1 AND a.claim_id=$2 AND a.action=$3 AND a.binding=$4
        AND a.device=$5 AND a.installation=$6 AND a.finalized_at IS NOT NULL AND NOT a.denied
        AND c.issue_op=$7 AND c.challenge_id=$8 AND c.device=a.device
        AND a.issue_flow=c.flow_id AND a.issue_purpose=c.purpose AND a.issue_channel=c.channel
        AND a.issue_target=c.destination_ref AND a.issued_at=c.issued_at
        AND a.issue_expires=c.expires_at AND a.issue_retry=c.retry_at
        AND c.issued_at BETWEEN a.admitted_at AND a.finalized_at
        AND a.until_at>clock_timestamp() AND c.expires_at>clock_timestamp() FOR SHARE OF a`
			var one int
			if tx.QueryRowContext(ctx, final, w.Environment, w.ClaimID, w.Action, w.Binding, w.Device, w.Installation, w.Operation, b.ChallengeID).Scan(&one) != nil ||
				one != 1 || ctx.Err() != nil {
				return Denied
			}
		}
		return nil
	}
	if state != "ready" && state != "consumed" {
		return Stale
	}
	if !changed && (!expires.Equal(actual.otp.expires) || !retry.Equal(actual.otp.retry)) {
		return Denied
	}
	if phase == EntryBefore && state != "ready" {
		return Denied
	}
	const source = `SELECT 1 FROM authority.lock_entry_nonce($1,NULL,$2) n
 JOIN authority.entry_claim a ON (a.environment,a.claim_id)=(n.environment,n.claim_id)
 JOIN otp.challenge c ON (c.environment,c.issue_op)=(n.environment,n.operation)
 WHERE n.environment=$1 AND n.operation=$2 AND n.mode='execute'
 AND (n.action IN ('sendOTP','beginEdit') OR
      (n.action='startAuth' AND c.purpose IN ('signup','new_owner') AND c.channel='sms'))
 AND n.device=$3 AND n.installation=$4 AND c.device=n.device
 AND a.issue_ref=c.challenge_id AND a.issue_flow=c.flow_id AND a.issue_target=c.destination_ref
 AND a.issue_purpose=c.purpose AND a.issue_channel=c.channel AND a.issued_at=c.issued_at
 AND a.issue_expires=c.expires_at AND a.issue_retry=c.retry_at
 AND a.action=n.action AND a.device=n.device AND a.installation=n.installation
 AND a.binding=n.binding AND NOT a.denied AND a.finalized_at IS NOT NULL
 AND a.until_at=n.valid_until AND a.admitted_at>=n.consumed_at AND n.key_id=$5 AND n.certificate_hash=$6
 AND c.challenge_id=$7 AND c.issued_at BETWEEN a.admitted_at AND a.finalized_at
 AND n.revoked_at IS NULL FOR SHARE OF a`
	var one int
	if tx.QueryRowContext(ctx, source, w.Environment, issued, w.Device, w.Installation, w.KeyID[:], w.Certificate[:], b.ChallengeID).Scan(&one) != nil || one != 1 {
		return Denied
	}
	// Before the write, the authority may already have consumed the proof.
	// Only the final protected head may be checked as the successor.
	if !changed && state == "ready" {
		if phase != EntryBefore && phase != EntryClaimed {
			return Denied
		}
		// A miss consumes the proof but keeps the challenge ready. Lock by
		// operation alone so an unrelated binding cannot look like absence.
		const pending = `SELECT p.challenge_id, p.consumed_at IS NOT NULL,
       (p.staged_at>=c.issued_at AND p.staged_at<=clock_timestamp() AND
        c.expires_at>clock_timestamp() AND c.state='ready' AND
        (p.replay_tag IS NOT NULL)=(c.channel='sms' AND p.matched))
      FROM otp.proof p JOIN otp.challenge c USING(environment,challenge_id)
      WHERE p.environment=$1 AND p.operation_id=$2 FOR SHARE OF p,c`
		var id string
		var consumed, valid bool
		err := tx.QueryRowContext(ctx, pending, w.Environment, w.Operation).Scan(&id, &consumed, &valid)
		if ctx.Err() != nil {
			return Unavailable
		}
		if err == sql.ErrNoRows {
			return nil
		}
		if err != nil || id != b.ChallengeID || !valid {
			return Denied
		}
		if !consumed {
			return nil
		}
		if phase != EntryClaimed {
			return Denied
		}
		// The pre-CAS phase must validate a consumed miss using the same
		// proof/claim checks below as the resulting protected head.
	}
	const proof = `SELECT p.matched, c.tag IS NULL
 FROM otp.proof p
 JOIN otp.challenge c ON (c.environment,c.challenge_id)=(p.environment,p.challenge_id)
 JOIN authority.entry_claim a ON a.environment=p.environment AND a.claim_id=$4
 WHERE p.environment=$1 AND p.operation_id=$2 AND p.challenge_id=$3
 AND a.action='checkOTP' AND a.binding=$5 AND a.device=$6 AND a.installation=$7
 AND c.issued_at<=p.staged_at AND p.staged_at<=p.consumed_at
 AND p.consumed_at>=a.admitted_at AND p.consumed_at<=clock_timestamp()
 AND p.consumed_at<c.expires_at AND p.consumed_at<a.until_at
 AND c.expires_at>clock_timestamp() AND a.until_at>clock_timestamp()
 AND (p.replay_tag IS NOT NULL)=(c.channel='sms' AND p.matched)
 AND ((a.finalized_at IS NULL AND NOT a.denied AND a.admitted_tx=pg_current_xact_id()
       AND p.xmin=pg_current_xact_id()::xid AND (NOT p.matched OR c.xmin=pg_current_xact_id()::xid))
      OR (a.finalized_at>=p.consumed_at AND a.finalized_at<=clock_timestamp()
          AND p.matched<>a.denied))
 FOR SHARE OF p,c,a`
	var matched, empty bool
	if tx.QueryRowContext(ctx, proof, w.Environment, w.Operation, b.ChallengeID, w.ClaimID, w.Binding, w.Device, w.Installation).Scan(&matched, &empty) != nil ||
		ctx.Err() != nil || matched != (state == "consumed") || empty != (matched || b.Channel == SMS) ||
		phase == EntryFinal && !matched || phase == EntryRejected && matched {
		return Denied
	}
	if !changed {
		if phase != EntryClaimed {
			return Denied
		}
		return nil
	}
	if !matched {
		if actual.step != b.Channel || actual.dest != b.DestinationRef || actual.otp.binding != b ||
			!expires.Equal(actual.otp.expires) || !retry.Equal(actual.otp.retry) || actual.sends < 1 {
			return Denied
		}
		return nil
	}
	if actual.otp != (challenge{}) || actual.sends != 0 {
		return Stale
	}
	step, dest := Edit, b.DestinationRef
	switch b.Purpose {
	case Login:
		if b.Channel != Mail {
			return Denied
		}
		step = PIN
	case Replace, Signup:
		if b.Channel == SMS {
			step, dest = Mail, ""
		} else if b.Channel == Mail {
			step = Profile
		} else {
			return Denied
		}
	case Phone:
		if b.Channel != SMS {
			return Denied
		}
	case Email, OpenPIN, ErasePIN:
		if b.Channel != Mail {
			return Denied
		}
	default:
		return Denied
	}
	if actual.step != step || actual.dest != dest || b.Channel == SMS && !actual.smsOK || b.Channel == Mail && !actual.mailOK {
		return Stale
	}
	return nil
}

// CheckSignedControl supplements the caller's already locked EntryFinal
// revalidation. CheckControlReceipt inspects the journal and current head
// directly. It does not invoke the revalidator or acquire a writer.
func (w EntryWitness) CheckSignedControl(ctx context.Context, tx *sql.Tx, current func() bool, locked EntryLock) error {
	if w.Receipt || w.ControlRevision == 0 {
		return Denied
	}
	g, err := w.grant(current, locked)
	if err != nil {
		return err
	}
	return g.CheckControlReceipt(ctx, tx, w.ControlRevision)
}

// LockRestartDispatch is limited to the one executing restartAccount lease.
// Normal admission and every pre-retirement check use Lock unchanged. Only
// this command's own fully recorded retirement can move its D1 policy by
// one. Verify the same execute nonce, hardware key, principal, fence and
// journal both before commit and when resolving the terminal reference.
func (w EntryWitness) LockRestartDispatch(ctx context.Context, tx *sql.Tx, owner Owner, epoch uint64) (EntryPhase, error) {
	if !w.valid() || w.Receipt || w.RestartRead != "" || w.Action != "restartAccount" || !owner.valid() ||
		!entryRef.MatchString(owner.ID) || epoch == 0 || epoch >= 1<<63-1 || w.PolicyRevision >= maxEntryNumber {
		return 0, Denied
	}
	start, err := sampleEntry(ctx, tx)
	if err != nil || !start.before(w.ValidUntil) {
		return 0, Expired
	}
	var revision uint64
	const policy = `SELECT revision FROM d1.control
 WHERE singleton AND environment=$1 AND current_setting('transaction_read_only')='off'
 AND NOT pg_is_in_recovery() FOR SHARE`
	if tx.QueryRowContext(ctx, policy, w.Environment).Scan(&revision) != nil {
		return 0, Denied
	}
	if revision == w.PolicyRevision {
		return w.Lock(ctx, tx)
	}
	if revision != w.PolicyRevision+1 {
		return 0, Stale
	}

	// The original PIN issuance and the dispatch have different bindings
	// and lifetimes. This checks the live dispatch, never renews the PIN.
	const q = `SELECT 1 FROM authority.lock_entry_key($1,$2) k
 JOIN authority.lock_entry_nonce($1,$3,NULL) n ON (k.environment,k.key_id)=(n.environment,n.key_id)
 JOIN authority.restart_intent h ON (h.environment,h.claim_id)=(n.environment,n.claim_id)
 JOIN authority.restart_terminal t ON (t.environment,t.claim_id)=(n.environment,n.claim_id)
 JOIN authority.restart_fence f ON (f.environment,f.claim_id)=(n.environment,n.claim_id)
 JOIN authority.retired r ON (r.environment,r.account_id,r.generation)=(f.environment,f.account_id,f.generation)
 JOIN d1.accounts a ON a.id=f.account_id AND a.generation=f.generation
 JOIN m2.operations o ON (o.owner_id,o.generation,o.operation_id)=(f.account_id,f.generation,f.claim_id)
 WHERE n.environment=$1 AND n.key_id=$2 AND n.authorization_id=$3 AND n.nonce=$4
 AND n.mode='execute' AND n.action='restartAccount' AND n.claim_id=$5 AND n.operation=$6
 AND n.device=$7 AND n.installation=$8 AND n.binding=$9 AND n.request_tag=$10
 AND n.certificate_hash=$11 AND n.policy_revision=$12 AND n.valid_until=$13
 AND n.consumed_at<=clock_timestamp() AND n.valid_until>clock_timestamp() AND n.revoked_at IS NULL
 AND k.device=n.device AND k.installation=n.installation AND k.certificate_hash=n.certificate_hash
 AND k.revoked_at IS NULL AND k.not_before<=clock_timestamp() AND k.not_after>=n.valid_until
 AND h.phase='consumed' AND h.consumed_digest IS NOT NULL AND h.dispatch_binding IS NOT NULL
 AND t.state='committed' AND t.receipt_ref IS NOT NULL AND f.account_id=$14 AND f.generation=$15
 AND a.status='terminated' AND r.account_epoch=a.epoch AND a.epoch=$16
 AND r.policy_revision=$17 AND o.revision=r.policy_revision AND o.kind='account.restarted'
 AND o.resource=a.id AND o.subject=a.id AND o.binding=f.claim_id AND o.item_seq=f.cutover
 AND o.committed_at BETWEEN n.consumed_at AND clock_timestamp()
 FOR SHARE OF a,h`
	var one int
	if tx.QueryRowContext(ctx, q, w.Environment, w.KeyID[:], w.AuthorizationID, w.Nonce[:], w.ClaimID, w.Operation, w.Device, w.Installation,
		w.Binding, w.RequestTag[:], w.Certificate[:], w.PolicyRevision, w.ValidUntil, owner.ID, owner.Generation, epoch+1, revision).Scan(&one) != nil || one != 1 {
		return 0, Denied
	}
	end, err := sampleEntry(ctx, tx)
	if err != nil || end.db.Before(start.db) || !start.before(w.ValidUntil) || !end.before(w.ValidUntil) || ctx.Err() != nil {
		return 0, Expired
	}
	return EntryExternal, nil
}
