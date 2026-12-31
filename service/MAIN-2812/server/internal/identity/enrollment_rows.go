package identity

import (
	"context"
	"database/sql"
)

// Even the first SMS requires the exact flow previously committed by
// startAuth. Never create an enrollment on the OTP endpoint.
// host.bindEnrollOTP supplies budget and proof only after the row is locked.
type SQLEnrollmentRows struct{ Challenge SQLChallenge }

var _ EnrollmentOTPRows = (*SQLEnrollmentRows)(nil)

func (r *SQLEnrollmentRows) LockEnrollmentOTP(ctx context.Context, tx *sql.Tx, key string) (LockedEnrollmentOTP, error) {
	var zero LockedEnrollmentOTP
	if r == nil {
		return zero, Unavailable
	}
	s := &r.Challenge
	b := s.Expected
	if !s.Request.Platform.Mobile() || b.Purpose != Signup && b.Purpose != Replace {
		return zero, Denied
	}
	t, err := s.lock(ctx, tx, key)
	if err != nil {
		return zero, err
	}
	f := t.old
	if t.version == 0 || t.binding != b || !f.valid(t.at) || !f.MatchesDevice(t.grant.Device, f.req.Platform) || f.mailOK ||
		b.Purpose == Signup && f.owner != (Owner{}) || b.Purpose == Replace && (!f.owner.valid() || f.owner.PhoneRef != f.req.PhoneRef) {
		return zero, Denied
	}
	var mail string
	switch b.Channel {
	case SMS:
		if f.smsOK || f.dest != f.req.PhoneRef || b.DestinationRef != f.req.PhoneRef {
			return zero, Denied
		}
	case Mail:
		if !f.smsOK || b.DestinationRef == "" || f.dest != "" && f.dest != b.DestinationRef ||
			f.dest == "" && t.grant.Action != "sendOTP" {
			return zero, Denied
		}
		mail = b.DestinationRef
	default:
		return zero, Denied
	}
	locked := LockedEnrollmentOTP{Request: f.req, Owner: f.owner, At: t.at, Channel: b.Channel,
		ChallengeID: b.ChallengeID, MailRef: mail, Limits: t.limits}
	locked.Current = &f
	s.turn.Store(t)
	return locked, nil
}

func (r *SQLEnrollmentRows) SaveEnrollmentOTP(ctx context.Context, tx *sql.Tx, key string, next Flow, d *Dispatch) (int64, error) {
	if r == nil {
		return 0, Unavailable
	}
	t := r.Challenge.turn.Swap(nil)
	if t == nil || t.version == 0 || t.binding != r.Challenge.Expected || t.binding.Purpose != Signup && t.binding.Purpose != Replace {
		return 0, Denied
	}
	switch t.binding.Channel {
	case SMS:
		if next.step != SMS && next.step != Mail || next.mailOK {
			return 0, Denied
		}
	case Mail:
		if !next.smsOK || next.step != Mail && !next.MatchesRegistration(t.binding.FlowID) {
			return 0, Denied
		}
	default:
		return 0, Denied
	}
	return t.save(ctx, tx, key, next, d)
}
