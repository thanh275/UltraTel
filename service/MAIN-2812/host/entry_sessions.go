package host

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"time"

	"ultratel.local/chat/internal/access"
	"ultratel.local/chat/internal/devices"
	"ultratel.local/chat/internal/identity"
)

func ownerScope(owner identity.Owner, device string) access.Scope {
	return access.Scope{Account: owner.ID, Generation: owner.Generation, Device: device, PinEpoch: owner.PinEpoch}
}

// Signup locks the unused keyed phone in the same D1 order as enrollment.
// The protected A1 fence additionally holds the issuer's reservation. Never
// create a shadow account or derive an owner from a caller-supplied ID.
func (d EntryDecision) lockOwner(ctx context.Context, tx *sql.Tx, phase identity.EntryPhase) (identity.Owner, error) {
	var zero identity.Owner
	if d.Owner == zero {
		if d.Challenge.Action == "createQR" {
			return zero, nil
		}
		if d.Request.Purpose != identity.Signup || !validEntryIndex(d.PhoneIndex) {
			return zero, identity.Denied
		}
		if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "a1.phone."+d.PhoneIndex); err != nil {
			return zero, identity.Unavailable
		}
		var taken bool
		if tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT FROM d1.accounts WHERE phone_index=$1 AND status<>'terminated')`,
			d.PhoneIndex).Scan(&taken) != nil || taken {
			return zero, identity.Stale
		}
		return zero, nil
	}
	const q = `SELECT a.epoch,a.phone_index,p.revision,p.pin_epoch
 FROM d1.accounts a JOIN authority.principal p ON p.account_id=a.id AND p.generation=a.generation
 WHERE p.environment=$1 AND a.id=$2 AND a.generation=$3 AND a.status='active'
 AND NOT EXISTS(SELECT FROM authority.retired r WHERE r.environment=p.environment
 AND r.account_id=p.account_id AND r.generation=p.generation) FOR SHARE OF a,p`
	var epoch, rev, pin uint64
	var index string
	owner := d.Owner
	if tx.QueryRowContext(ctx, q, d.Challenge.Environment, owner.ID, owner.Generation).Scan(&epoch, &index, &rev, &pin) != nil ||
		epoch != d.OwnerEpoch {
		return zero, identity.Denied
	}
	want := d.PhoneIndex
	if d.Challenge.Action == "changeIdentity" && rev == d.EditedOwner.Revision &&
		(phase == identity.EntryClaimed || phase == identity.EntryFinal) {
		owner = d.EditedOwner
		if d.Request.Purpose == identity.Phone {
			want = d.EditedPhoneIndex
		}
	} else if d.Challenge.Action == "changeIdentity" && d.Request.Purpose == identity.Phone && phase == identity.EntryClaimed &&
		index == d.EditedPhoneIndex && rev == d.Owner.Revision {
		// stageAccount moves D1 and the sealed directory before SaveIdentity
		// checks the old principal. Only the CAS transaction may observe this
		// intermediate pair, after consuming its exact edit authorization.
		const moving = `SELECT 1 FROM d1.accounts a JOIN authority.edit_grant h
 ON h.account_id=a.id AND h.generation=a.generation
 JOIN authority.edit_authorization x ON x.environment=h.environment AND x.flow_id=h.flow_id
 JOIN authority.entry_claim c ON c.environment=x.environment AND c.claim_id=x.consumed_by
 WHERE h.environment=$1 AND a.id=$2 AND a.generation=$3 AND a.phone_index=$4
 AND a.xmin=pg_current_xact_id()::xid AND x.xmin=pg_current_xact_id()::xid
 AND h.stage='authorized' AND h.flow_id=$5 AND h.version=$6 AND h.claim_id=x.issued_by
 AND h.owner_revision=$7 AND h.pin_epoch=$8 AND x.version=h.version AND x.owner_revision=h.owner_revision
 AND x.proof_ref=$9 AND c.claim_id=$10 AND c.action='changeIdentity'
 AND c.installation=$11 AND c.device=$12 AND h.device=c.device AND h.installation=c.installation
 AND c.admitted_tx=pg_current_xact_id() AND c.finalized_at IS NULL AND NOT c.denied
 AND c.until_at>clock_timestamp() FOR SHARE OF h,x,c`
		var one int
		if tx.QueryRowContext(ctx, moving, d.Challenge.Environment, d.Owner.ID, d.Owner.Generation, index, d.Request.FlowID, d.FlowVersion,
			d.Owner.Revision, d.Owner.PinEpoch, d.EditRef, d.ClaimID, d.Installation, d.Device).Scan(&one) != nil || one != 1 {
			return zero, identity.Stale
		}
		want = d.EditedPhoneIndex
	} else if d.Challenge.Action == "changeIdentity" && phase == identity.EntryFinal {
		return zero, identity.Stale
	}
	if rev != owner.Revision || pin != owner.PinEpoch || want != index {
		return zero, identity.Stale
	}
	return owner, nil
}

func (d EntryDecision) requiresTicket() bool {
	switch d.Challenge.Action {
	case "approveQR", "claimQR", "beginEdit", "changeIdentity", "refreshLocked":
		return true
	case "sendOTP", "checkOTP":
		return entryEdit(d.Request.Purpose)
	case "unlock":
		return d.UnlockClass == "session"
	}
	return false
}

// A3 projects a PIN/refresh transition before the protected registry is
// written. Only the transaction that actually wrote that projection may
// observe this narrow intermediate state. No projected ticket is returned.
func (d EntryDecision) ownProjection(ctx context.Context, tx *sql.Tx, t devices.Ticket) bool {
	const q = `SELECT valid_until FROM authority.device
 WHERE environment=$1 AND account_id=$2 AND generation=$3 AND device_id=$4 AND session_digest=$5
 AND device_epoch IN ($6::bigint,$6::bigint+1) AND revision=$7 AND pin_epoch=$8 AND issued_epoch=$9
 AND platform=$10 AND NOT revoked AND xmin=pg_current_xact_id()::xid FOR SHARE`
	var until time.Time
	s := t.Scope
	if tx.QueryRowContext(ctx, q, d.Challenge.Environment, s.Account, s.Generation, s.Device, d.Session.Digest[:],
		d.Session.Epoch, d.Session.Revision, s.PinEpoch, d.OwnerEpoch, d.Platform).Scan(&until) != nil {
		return false
	}
	now, err := admissionClock(ctx, tx)
	return err == nil && now.Before(until)
}

// Return the exact session only from the encrypted registry. A bearer,
// desktop QR or PIN envelope never supplies an authoritative session value.
func (d EntryDecision) lockSession(ctx context.Context, tx *sql.Tx, phase identity.EntryPhase, v devices.RegistryVault,
	owner identity.Owner) (devices.Ticket, error) {
	var zero devices.Ticket
	if owner == (identity.Owner{}) {
		if d.requiresTicket() || d.Session != (SignedSession{}) {
			return zero, identity.Denied
		}
		return zero, nil
	}
	device := d.Device
	s := d.Session
	if d.requiresTicket() {
		if s.Device == "" || s.Installation == "" || s.Epoch == 0 || s.Revision == 0 || s.Digest == [32]byte{} {
			return zero, identity.Denied
		}
		if d.Challenge.Action == "claimQR" {
			if s.Device == device {
				return zero, identity.Denied
			}
			device = s.Device
		} else if s.Device != device || s.Installation != d.Installation {
			return zero, identity.Denied
		}
	} else if s != (SignedSession{}) {
		return zero, identity.Denied
	}
	scope := ownerScope(owner, device)
	reg, _, err := v.Load(ctx, tx, scope)
	if err != nil || reg.Owner != owner {
		return zero, identity.Stale
	}
	// Only fresh PIN completion can add a recognition mapping. Before
	// that point no receipt may infer recognition from a new device ID.
	fresh := !d.requiresTicket()
	if fresh && (phase != identity.EntryFinal || d.Challenge.Action != "unlock") {
		return zero, nil
	}
	installationID := s.Installation
	if fresh {
		installationID = d.Installation
	}
	// The protected registry is locked by Load. The insert-only mapping
	// is unique in both directions and read in this serializable snapshot.
	const installation = `SELECT 1 FROM authority.known_installation
 WHERE environment=$1 AND account_id=$2 AND generation=$3 AND installation=$4 AND device_id=$5
 AND current_setting('transaction_isolation')='serializable'`
	var one int
	if tx.QueryRowContext(ctx, installation, d.Challenge.Environment, scope.Account, scope.Generation,
		installationID, device).Scan(&one) != nil || one != 1 {
		return zero, identity.Denied
	}
	m, ok := reg.Machines[device]
	if fresh {
		if !ok || m.ID != device || m.Revision == 0 || m.Info.Platform != d.Platform {
			return zero, identity.Stale
		}
		return zero, nil
	}
	if !ok || m.Session == "" || m.Revoked || sha256.Sum256([]byte(m.Session)) != s.Digest {
		return zero, identity.Denied
	}
	if d.Challenge.Action == "claimQR" {
		if !entryPhone(m.Info.Platform) {
			return zero, identity.Denied
		}
	} else if m.Info.Platform != d.Platform {
		return zero, identity.Denied
	}
	gate := d.Challenge.Action == "unlock" || d.Challenge.Action == "refreshLocked"
	rotated := owner.PinEpoch != d.Owner.PinEpoch
	advanced := phase == identity.EntryClaimed || phase == identity.EntryFinal
	expected := s.Epoch
	revision := s.Revision
	if rotated {
		if !advanced || d.Challenge.Action != "changeIdentity" || m.Unlocked {
			return zero, identity.Denied
		}
		expected++
		revision++
	} else if advanced && gate && m.Epoch == s.Epoch+1 {
		expected++
	}
	ticket := devices.Ticket{Scope: scope, Epoch: m.Epoch, Session: m.Session}
	if m.Epoch != expected || m.Revision != revision || !reg.Current(ticket) {
		return zero, identity.Stale
	}
	if gate && phase == identity.EntryClaimed && d.ownProjection(ctx, tx, ticket) {
		return zero, nil
	}
	now, err := v.CheckTicket(ctx, tx, reg, ticket)
	if err != nil || !gate && !rotated && !reg.Authorize(ticket, now) {
		return zero, identity.Denied
	}
	return ticket, nil
}
