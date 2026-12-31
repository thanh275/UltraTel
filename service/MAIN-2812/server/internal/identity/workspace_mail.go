package identity

import (
	"context"
	"database/sql"
	"time"
)

// LockedWorkspaceMail is trusted server-only state, never a client payload.
// At is canonical storage time. Device and Platform identify the verified
// installation. AuthenticatedGrant binds this operation to the current owner,
// request and installation. Eligible reflects the current login policy.
type LockedWorkspaceMail struct {
	Operation, Action   string
	Request             Request
	Owner               Owner
	Device              string
	Platform            Platform
	InstallationVerified bool
	AuthenticatedGrant  bool
	Eligible            bool
	At                  time.Time
	Current             *Flow
	ChallengeID         string
	Limits              Limits
	Budget              Budget
	Proof               OTPAuthority
}

// WorkspaceMailRows must claim the operation once and lock its exact action,
// existing login request, flow, owner, installation, grant and eligibility
// through commit. Generate globally unique challenge IDs for sends and bind
// checks to the claimed challenge. Budget reservations and single-use proof
// consumption must use the supplied context and transaction under these locks.
// SaveWorkspaceMail must CAS the locked versions, consume the operation and
// persist the flow, including spent attempts, with the exact non-nil dispatch
// in a transactional outbox. Storage must authoritatively recheck all applicable
// request, grant, installation and challenge deadlines at commit, including the
// original challenge deadline after successful verification. No external I/O,
// delivery, independent commit, retry or retention of transaction-bound values.
type WorkspaceMailRows interface {
	LockWorkspaceMail(context.Context, *sql.Tx, string) (LockedWorkspaceMail, error)
	SaveWorkspaceMail(context.Context, *sql.Tx, string, Flow, *Dispatch) (int64, error)
}

// WorkspaceMail handles workspace login email OTPs for EntryCommands.LoginMailOTP.
// IP and AN use MobileMail. Verification advances only to PIN entry.
type WorkspaceMail struct{ Rows WorkspaceMailRows }

// Run executes one operation without retrying an ambiguous commit.
func (w WorkspaceMail) Run(ctx context.Context, db *sql.DB, operation string) error {
	if enrollmentOTPNil(ctx) || db == nil || enrollmentOTPNil(w.Rows) || operation == "" || ctx.Err() != nil {
		return Unavailable
	}
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return Unavailable
	}
	defer tx.Rollback()

	locked, err := w.Rows.LockWorkspaceMail(ctx, tx, operation)
	if err != nil || ctx.Err() != nil {
		return Unavailable
	}
	if locked.Operation != operation || (locked.Action != "sendOTP" && locked.Action != "checkOTP") || locked.ChallengeID == "" {
		return Denied
	}
	r := locked.Request
	switch r.Platform {
	case "PA", "TA", "MC", "WN", "WB":
	default:
		return Denied
	}
	if r.Purpose != Login || r.FlowID == "" || r.Device == "" || r.Until.IsZero() ||
		!locked.Owner.valid() || r.PhoneRef != locked.Owner.PhoneRef ||
		locked.Device != r.Device || locked.Platform != r.Platform ||
		!locked.InstallationVerified || !locked.AuthenticatedGrant || !locked.Eligible {
		return Denied
	}
	if locked.At.IsZero() {
		return Unavailable
	}
	if !locked.At.Before(r.Until) {
		return Expired
	}
	if locked.Current == nil {
		return Stale
	}
	f := *locked.Current
	if f.req != r || f.owner != locked.Owner || !f.valid(locked.At) ||
		f.step != Mail || f.mailOK || f.dest != locked.Owner.MailRef {
		return Stale
	}
	binding := Binding{
		FlowID: r.FlowID, Device: r.Device, DestinationRef: locked.Owner.MailRef,
		ChallengeID: locked.ChallengeID, Purpose: Login, Channel: Mail,
	}
	var dispatch *Dispatch
	var result error
	if locked.Action == "sendOTP" {
		if enrollmentOTPNil(locked.Budget) || locked.Proof != nil {
			return Unavailable
		}
		d, err := f.Issue(locked.At, Mail, locked.ChallengeID, locked.Limits, locked.Budget)
		if err != nil {
			return enrollmentOTPError(err)
		}
		if d.Scope != binding || !locked.At.Before(d.Expires) || d.Expires.After(r.Until) || !locked.At.Before(d.Retry) {
			return Stale
		}
		dispatch = &d
	} else {
		if enrollmentOTPNil(locked.Proof) || locked.Budget != nil {
			return Unavailable
		}
		if f.otp.binding != binding {
			return Denied
		}
		left := f.otp.left
		if err := f.Check(locked.At, binding, locked.Proof); err != nil {
			if err != Denied || left <= 0 || f.otp.left != left-1 {
				return enrollmentOTPError(err)
			}
			result = Denied
		} else if !f.CanEnterPIN(locked.At, locked.Owner, locked.Device) {
			return Stale
		}
	}
	if ctx.Err() != nil {
		return Unavailable
	}
	n, err := w.Rows.SaveWorkspaceMail(ctx, tx, operation, f, dispatch)
	if err != nil || ctx.Err() != nil {
		return Unavailable
	}
	if n != 1 {
		return Stale
	}
	if err := tx.Commit(); err != nil {
		return Unavailable
	}
	return result
}
