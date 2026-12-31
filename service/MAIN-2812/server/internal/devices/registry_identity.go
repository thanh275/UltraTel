package devices

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"math"
	"reflect"
	"time"

	"ultratel.local/chat/internal/identity"
)

// IdentityEdit identifies a previously committed, matched challenge. The
// caller has already consumed its authorization, staged the directory or
// credential change, and retired protected handles in this transaction.
// Ordinary RegistryVault.Save never accepts this transition.
type IdentityEdit struct {
	Claim                        identity.EntryGrant
	Flows                        identity.FlowVault
	Actor                        Ticket
	Grant                        identity.Grant
	Request                      identity.Request
	Binding                      identity.Binding
	Proof                        string
	FlowVersion, RegistryVersion uint64
}

// Derive the entire successor independently. A sessionless pending failure
// has no device projection. A revoked session remains revoked with no digest.
func (e IdentityEdit) successor(old Registry) (Registry, error) {
	g, r, b, a := e.Grant, e.Request, e.Binding, e.Actor
	if g.Owner != old.Owner || g.Device != a.Scope.Device || g.Session != a.Session || g.Epoch != a.Epoch ||
		g.Device != r.Device || g.Device != e.Claim.Device || g.FlowID != r.FlowID || g.Purpose != r.Purpose || g.Until != r.Until ||
		r.Platform != old.Machines[g.Device].Info.Platform || r.PhoneRef != "" && r.PhoneRef != old.Owner.PhoneRef ||
		b.FlowID != r.FlowID || b.Device != r.Device || b.Purpose != r.Purpose || !registryRef.MatchString(b.ChallengeID) ||
		!registryRef.MatchString(b.DestinationRef) || g.Owner.Revision >= 9007199254740991 {
		return Registry{}, identity.Denied
	}
	want := old.Copy()
	want.Owner.Revision++
	switch r.Purpose {
	case identity.Phone:
		if b.Channel != identity.SMS || (!r.Platform.Mobile() && !r.Platform.Desktop()) || b.DestinationRef != g.Target || g.Target == old.Owner.PhoneRef {
			return Registry{}, identity.Denied
		}
		want.Owner.PhoneRef = g.Target
	case identity.Email:
		if b.Channel != identity.Mail || b.DestinationRef != g.Target || g.Target == old.Owner.MailRef {
			return Registry{}, identity.Denied
		}
		want.Owner.MailRef = g.Target
	case identity.OpenPIN, identity.ErasePIN:
		if b.Channel != identity.Mail || b.DestinationRef != old.Owner.MailRef || g.Target != "" || old.Owner.PinEpoch >= math.MaxInt64 {
			return Registry{}, identity.Denied
		}
		want.Owner.PinEpoch++
		if r.Purpose == identity.ErasePIN {
			want.EraseSet = true
		}
		for id, m := range want.Machines {
			if m.Revoked || m.Session == "" {
				continue
			}
			if m.Revision >= math.MaxInt64 || m.Epoch >= math.MaxInt64 {
				return Registry{}, identity.Stale
			}
			m.Epoch++
			m.Revision++
			m.Unlocked = false
			want.Machines[id] = m
		}
	default:
		return Registry{}, identity.Denied
	}
	if !validateRegistry(want.Scope(g.Device), want.Owner.Revision, want) {
		return Registry{}, identity.Denied
	}
	return want, nil
}

// Check both sides against the complete locked device set. Snapshot the actual
// expiry of each session so a rotation cannot extend or shorten its lifetime.
func (v RegistryVault) editProjection(ctx context.Context, tx *sql.Tx, r Registry) (map[string]time.Time, error) {
	o := r.Owner
	const q = `SELECT d.device_id,d.platform,d.device_epoch,d.revision,d.pin_epoch,d.remote_locked,d.revoked,d.unlocked,
 d.failures,d.blocked_until,d.session_digest,d.valid_until,d.issued_epoch=a.epoch
 FROM authority.device d JOIN d1.accounts a ON a.id=d.account_id AND a.generation=d.generation
 WHERE d.environment=$1 AND d.account_id=$2 AND d.generation=$3 AND a.status='active'
 ORDER BY d.device_id FOR UPDATE OF d`
	rows, err := tx.QueryContext(ctx, q, v.Environment, o.ID, o.Generation)
	if err != nil {
		return nil, identity.Unavailable
	}
	defer rows.Close()
	deadlines := make(map[string]time.Time)
	for rows.Next() {
		var id string
		var m Device
		var pin uint64
		var blocked sql.NullTime
		var digest []byte
		var deadline time.Time
		var issued bool
		if rows.Scan(&id, &m.Info.Platform, &m.Epoch, &m.Revision, &pin, &m.Remote, &m.Revoked, &m.Unlocked,
			&m.Attempts.Failures, &blocked, &digest, &deadline, &issued) != nil {
			return nil, identity.Unavailable
		}
		d, ok := r.Machines[id]
		if !ok || !issued || deadline.IsZero() || pin != o.PinEpoch || m.Info.Platform != d.Info.Platform ||
			m.Revision != d.Revision || m.Epoch != d.Epoch || m.Unlocked != d.Unlocked || m.Revoked != d.Revoked ||
			m.Remote != d.Remote || m.Attempts.Failures != d.Attempts.Failures || blocked.Valid != !d.Attempts.Until.IsZero() ||
			blocked.Valid && !blocked.Time.Equal(d.Attempts.Until.Truncate(time.Microsecond)) {
			return nil, identity.Stale
		}
		if m.Revoked {
			if digest != nil {
				return nil, identity.Stale
			}
		} else {
			sum := sha256.Sum256([]byte(d.Session))
			if d.Session == "" || subtle.ConstantTimeCompare(digest, sum[:]) != 1 {
				return nil, identity.Stale
			}
		}
		deadlines[id] = deadline.UTC()
	}
	if rows.Close() != nil || rows.Err() != nil || ctx.Err() != nil {
		return nil, identity.Unavailable
	}
	for id, d := range r.Machines {
		if _, present := deadlines[id]; present != (d.Revoked || d.Session != "") {
			return nil, identity.Stale
		}
	}
	return deadlines, nil
}

func (e IdentityEdit) authorized(ctx context.Context, tx *sql.Tx) error {
	c, b, o := e.Claim, e.Binding, e.Grant.Owner
	// The previous claim and proof must be committed. Only the consumption
	// and pending changeIdentity may belong to this transaction. Read the
	// spent proof and immutable installation without requiring UPDATE rights.
	const q = `SELECT x.owner_revision
 FROM authority.edit_authorization x JOIN authority.edit_grant h USING(environment,flow_id)
 JOIN authority.entry_flow f USING(environment,flow_id)
 JOIN authority.entry_claim p ON p.environment=x.environment AND p.claim_id=x.issued_by
 JOIN authority.entry_claim c ON c.environment=x.environment AND c.claim_id=x.consumed_by
 JOIN otp.proof v ON v.environment=x.environment AND v.operation_id=x.proof_op
 JOIN otp.challenge k ON k.environment=v.environment AND k.challenge_id=v.challenge_id
 JOIN authority.known_installation i ON i.environment=c.environment AND i.device_id=c.device AND i.installation=c.installation
 JOIN d1.control policy ON policy.singleton AND policy.environment=h.environment AND policy.revision=h.policy_revision
 JOIN authority.device d ON d.environment=h.environment AND d.account_id=h.account_id AND d.generation=h.generation AND d.device_id=h.device
 WHERE x.environment=$1 AND x.flow_id=$2 AND x.version=$3 AND x.proof_ref=$4 AND x.consumed_by=$5
 AND x.xmin=pg_current_xact_id()::xid AND x.version=h.version AND f.version=h.version AND NOT f.terminal
 AND h.stage='authorized' AND h.claim_id=x.issued_by AND h.installation=c.installation AND h.flow_until=$6
 AND h.device=c.device AND h.challenge_id=k.challenge_id AND h.flow_until>clock_timestamp()
 AND c.action='changeIdentity' AND c.device=$7 AND c.installation=$8 AND c.binding=$9
 AND c.admitted_tx=pg_current_xact_id() AND c.finalized_at IS NULL AND c.until_at>clock_timestamp()
 AND p.action='checkOTP' AND p.device=c.device AND p.installation=c.installation
 AND p.admitted_tx<>c.admitted_tx AND NOT p.denied AND p.finalized_at<=c.admitted_at AND p.finalized_at<p.until_at
 AND k.challenge_id=$10 AND k.flow_id=h.flow_id AND k.device=c.device AND k.channel=$11 AND k.purpose=$12
 AND k.destination_ref=$13 AND k.state='consumed' AND k.tag IS NULL AND v.matched
 AND v.consumed_at BETWEEN p.admitted_at AND p.finalized_at AND v.consumed_at<k.expires_at
 AND i.account_id=$14 AND i.generation=$15 AND x.proof_op<>$16
 AND h.proof_op=x.proof_op AND h.account_id=i.account_id AND h.generation=i.generation AND h.owner_revision=x.owner_revision AND h.pin_epoch=$17
 AND d.revision=h.device_revision AND d.device_epoch=h.device_epoch AND d.pin_epoch=h.pin_epoch
 AND d.valid_until=h.device_until AND d.valid_until>clock_timestamp() AND d.unlocked AND NOT d.revoked AND NOT d.remote_locked
 AND authority.edit_lineage(h.environment,h.flow_id,c.claim_id,$16)
 FOR UPDATE OF h,x,f,d FOR SHARE OF c,p,policy`
	var revision uint64
	if tx.QueryRowContext(ctx, q, c.Environment, b.FlowID, e.FlowVersion, e.Proof, c.ClaimID, e.Request.Until, c.Device,
		c.Installation, c.Binding, b.ChallengeID, b.Channel, b.Purpose, b.DestinationRef, o.ID, o.Generation, c.Operation, o.PinEpoch).Scan(&revision) != nil ||
		revision != o.Revision || ctx.Err() != nil {
		return identity.Denied
	}
	return nil
}

func editCAS(ctx context.Context, tx *sql.Tx, n int64, q string, args ...any) error {
	result, err := tx.ExecContext(ctx, q, args...)
	if err != nil || result == nil || ctx.Err() != nil {
		return identity.Unavailable
	}
	if count, err := result.RowsAffected(); err != nil || count != n || ctx.Err() != nil {
		return identity.Stale
	}
	return nil
}

// SaveIdentity owns the principal, registry and device projections as a
// single CAS. Callers must roll back on every error, including after this CAS.
func (v RegistryVault) SaveIdentity(ctx context.Context, tx *sql.Tx, e IdentityEdit, before, next Registry) error {
	c, a := e.Claim, e.Actor
	if c.Environment != v.Environment || c.Action != "changeIdentity" || !c.FlowUntil.Equal(e.Request.Until) ||
		e.RegistryVersion == 0 || e.RegistryVersion >= math.MaxInt64 || e.FlowVersion < 2 || e.FlowVersion >= 9007199254740991 ||
		!registryRef.MatchString(e.Proof) || e.Proof == c.Operation || e.Proof == c.ClaimID || e.Proof == e.Binding.ChallengeID ||
		c.Check(ctx, tx) != nil {
		return identity.Denied
	}
	old, version, err := v.Load(ctx, tx, a.Scope)
	if err != nil || version != e.RegistryVersion || !reflect.DeepEqual(old, before) {
		return identity.Stale
	}
	at, err := v.CheckTicket(ctx, tx, old, a)
	if err != nil || !old.Authorize(a, at) || !at.Before(e.Request.Until) {
		return identity.Denied
	}
	if e.Flows.Environment != v.Environment {
		return identity.Denied
	}
	flow, nFlow, err := e.Flows.Load(ctx, tx, e.Request.FlowID)
	if err != nil || nFlow != e.FlowVersion || flow.Step() != identity.Edit || !flow.MatchesEdit(e.Grant, e.Request, e.Binding) {
		return identity.Denied
	}
	if err = e.authorized(ctx, tx); err != nil {
		return err
	}
	want, err := e.successor(old)
	if err != nil || !reflect.DeepEqual(want, next) {
		return identity.Denied
	}
	deadlines, err := v.editProjection(ctx, tx, old)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(registryRecord{1, want})
	defer clear(raw)
	if err != nil || len(raw) > 2097152 {
		return identity.Unavailable
	}
	input := bytes.Clone(raw)
	defer clear(input)
	sealed, err := v.Seal(ctx, v.scope(want.Scope(c.Device), version+1), input)
	if err != nil || len(sealed) == 0 || len(sealed) > 4194304 || bytes.Equal(raw, sealed) || ctx.Err() != nil {
		return identity.Unavailable
	}
	o, n := old.Owner, want.Owner
	if n.PinEpoch != o.PinEpoch {
		// A changed PIN gates every session. Retire all outstanding rights,
		// including an older epoch left behind by a previous device transition.
		const retire = `UPDATE authority.lease l SET revoked_at=d.revision FROM d1.control d
   WHERE d.singleton AND d.environment=$1 AND l.environment=d.environment AND l.account_id=$2
   AND l.generation=$3 AND l.revoked_at IS NULL`
		if _, err = tx.ExecContext(ctx, retire, v.Environment, o.ID, o.Generation); err != nil || ctx.Err() != nil {
			return identity.Unavailable
		}
		const project = `UPDATE authority.device SET pin_epoch=$5,unlocked=false,
   revision=CASE WHEN revoked THEN revision ELSE revision+1 END,
   device_epoch=CASE WHEN revoked THEN device_epoch ELSE device_epoch+1 END
   WHERE environment=$1 AND account_id=$2 AND generation=$3 AND pin_epoch=$4`
		if err = editCAS(ctx, tx, int64(len(deadlines)), project, v.Environment, o.ID, o.Generation, o.PinEpoch, n.PinEpoch); err != nil {
			return err
		}
	}
	const principal = `UPDATE authority.principal SET revision=$6,pin_epoch=$7
 WHERE environment=$1 AND account_id=$2 AND generation=$3 AND revision=$4 AND pin_epoch=$5`
	if err = editCAS(ctx, tx, 1, principal, v.Environment, o.ID, o.Generation, o.Revision, o.PinEpoch, n.Revision, n.PinEpoch); err != nil {
		return err
	}
	const registry = `UPDATE authority.registry SET version=version+1,sealed=$5
 WHERE environment=$1 AND account_id=$2 AND generation=$3 AND version=$4`
	if err = editCAS(ctx, tx, 1, registry, v.Environment, o.ID, o.Generation, version, sealed); err != nil {
		return err
	}
	fresh, count, err := v.Load(ctx, tx, want.Scope(c.Device))
	if err != nil || count != version+1 || !reflect.DeepEqual(fresh, want) {
		return identity.Stale
	}
	after, err := v.editProjection(ctx, tx, fresh)
	if err != nil || !reflect.DeepEqual(deadlines, after) {
		return identity.Stale
	}
	ticket := Ticket{Scope: fresh.Scope(c.Device), Session: a.Session, Epoch: fresh.Machines[c.Device].Epoch}
	end, err := v.CheckTicket(ctx, tx, fresh, ticket)
	if err != nil || end.Before(at) || !end.Before(e.Request.Until) || ctx.Err() != nil {
		return identity.Expired
	}
	return nil
}
