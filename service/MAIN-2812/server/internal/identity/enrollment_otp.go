package identity

import (
	"context"
	"database/sql"
	"reflect"
	"time"
)

// LockedEnrollmentOTP is trusted server-only state for a single operation.
// At and Owner are canonical current values. Exactly one of Budget and Proof
// is present. For issuance the server generates a globally unique ChallengeID.
type LockedEnrollmentOTP struct {
	Request              Request
	Owner                Owner
	At                   time.Time
	Current              *Flow
	Channel              Step
	ChallengeID, MailRef string
	Limits               Limits
	Budget               Budget
	Proof                OTPAuthority
}

// EnrollmentOTPRows must claim the operation exactly once and lock its private
// request, current owner and flow through commit. All deduplication, authority
// calls, single-use proof consumption, challenge uniqueness and reservations
// must use the supplied context and transaction under those locks, without
// network access. Save must conditionally persist the fresh flow against the
// locked versions, consume the operation and atomically enqueue the exact
// non-nil dispatch. All writes and events belong to this transaction. Neither
// method may commit, deliver events, retry or retain transaction-bound values.
type EnrollmentOTPRows interface {
	LockEnrollmentOTP(context.Context, *sql.Tx, string) (LockedEnrollmentOTP, error)
	SaveEnrollmentOTP(context.Context, *sql.Tx, string, Flow, *Dispatch) (int64, error)
}

func enrollmentOTPNil(v interface{}) bool {
	if v == nil {
		return true
	}
	r := reflect.ValueOf(v)
	switch r.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Ptr, reflect.Slice:
		return r.IsNil()
	}
	return false
}

func enrollmentOTPError(err error) error {
	switch err {
	case Denied, Expired, Limited, Stale, Unavailable:
		return err
	default:
		return Unavailable
	}
}

// RunEnrollmentOTP executes one private operation. Never retry an ambiguous commit.
func RunEnrollmentOTP(ctx context.Context, db *sql.DB, store EnrollmentOTPRows, operationID string) error {
	if enrollmentOTPNil(ctx) || db == nil || enrollmentOTPNil(store) || operationID == "" || ctx.Err() != nil {
		return Unavailable
	}
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return Unavailable
	}
	defer tx.Rollback()

	locked, err := store.LockEnrollmentOTP(ctx, tx, operationID)
	if err != nil || ctx.Err() != nil {
		return Unavailable
	}
	r := locked.Request
	if (r.Purpose != Signup && r.Purpose != Replace) || locked.ChallengeID == "" {
		return Denied
	}
	f, err := Start(locked.At, r, locked.Owner)
	if err != nil {
		return enrollmentOTPError(err)
	}
	issue := locked.Budget != nil
	if issue == (locked.Proof != nil) || (issue && enrollmentOTPNil(locked.Budget)) || (!issue && enrollmentOTPNil(locked.Proof)) {
		return Unavailable
	}
	if locked.Current == nil {
		if !issue || locked.Channel != SMS {
			return Denied
		}
	} else {
		f = *locked.Current
		if f.req != r || f.owner != locked.Owner {
			return Stale
		}
		if !f.valid(locked.At) {
			return Denied
		}
	}
	if f.step != locked.Channel || f.mailOK {
		return Denied
	}
	switch locked.Channel {
	case SMS:
		if f.smsOK || f.dest != r.PhoneRef || locked.MailRef != "" {
			return Denied
		}
	case Mail:
		if !f.smsOK || locked.MailRef == "" {
			return Denied
		}
		if f.dest == "" && issue {
			if err := f.BindMail(locked.At, locked.MailRef); err != nil {
				return enrollmentOTPError(err)
			}
		}
		if f.dest != locked.MailRef {
			return Denied
		}
	default:
		return Denied
	}

	var dispatch *Dispatch
	var result error
	if issue {
		d, err := f.Issue(locked.At, locked.Channel, locked.ChallengeID, locked.Limits, locked.Budget)
		if err != nil {
			return enrollmentOTPError(err)
		}
		dispatch = &d
	} else {
		binding := Binding{
			FlowID: r.FlowID, Device: r.Device, DestinationRef: f.dest,
			ChallengeID: locked.ChallengeID, Purpose: r.Purpose, Channel: locked.Channel,
		}
		left := f.otp.left
		if err := f.Check(locked.At, binding, locked.Proof); err != nil {
			if err != Denied || left <= 0 || f.otp.left != left-1 {
				return enrollmentOTPError(err)
			}
			result = Denied
		} else if locked.Channel == SMS {
			if f.step != Mail || !f.smsOK || f.dest != "" {
				return Denied
			}
		} else if f.step != Profile || !f.MatchesRegistration(r.FlowID) {
			return Denied
		}
	}
	if ctx.Err() != nil {
		return Unavailable
	}
	n, err := store.SaveEnrollmentOTP(ctx, tx, operationID, f, dispatch)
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
