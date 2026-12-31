package identity

import "time"

type Limits struct {
	Lifetime, Cooldown    time.Duration
	MaxAttempts, MaxSends int
}
type Binding struct {
	FlowID, Device, DestinationRef, ChallengeID string
	Purpose                                     Purpose
	Channel                                     Step
}
type challenge struct {
	binding        Binding
	expires, retry time.Time
	left           int
}
type Dispatch struct {
	Scope          Binding
	Expires, Retry time.Time
}

// Atomic reservation includes cross-flow per-destination/device budgets and uniqueness.
type Budget interface{ Reserve(Dispatch) error }

// Authority checks the proof out of band; no code, hash, or client verdict enters Flow.
type OTPAuthority interface{ VerifyOnce(Binding) (bool, error) }

func (f *Flow) Issue(at time.Time, channel Step, id string, limits Limits, budget Budget) (Dispatch, error) {
	if !f.valid(at) || f.step != channel || (channel != SMS && channel != Mail) || f.dest == "" || id == "" || id == f.otp.binding.ChallengeID {
		return Dispatch{}, Denied
	}
	if limits.Lifetime <= 0 || limits.Cooldown <= 0 || limits.MaxAttempts <= 0 || limits.MaxSends <= 0 || budget == nil {
		return Dispatch{}, Unavailable
	}
	if at.Before(f.otp.retry) || f.sends >= limits.MaxSends {
		return Dispatch{}, Limited
	}
	expire := at.Add(limits.Lifetime)
	if expire.After(f.req.Until) {
		expire = f.req.Until
	}
	d := Dispatch{Binding{f.req.FlowID, f.req.Device, f.dest, id, f.req.Purpose, channel}, expire, at.Add(limits.Cooldown)}
	if err := budget.Reserve(d); err != nil {
		return Dispatch{}, Limited
	}
	f.otp = challenge{d.Scope, d.Expires, d.Retry, limits.MaxAttempts}
	f.sends++
	return d, nil
}
func (f *Flow) Check(at time.Time, b Binding, authority OTPAuthority) error {
	if !f.valid(at) || !at.Before(f.otp.expires) {
		return Expired
	}
	if b != f.otp.binding || b.Channel != f.step || b.DestinationRef != f.dest || b.ChallengeID == "" {
		return Denied
	}
	if f.otp.left <= 0 {
		return Limited
	}
	if authority == nil {
		return Unavailable
	}
	ok, err := authority.VerifyOnce(b)
	if err != nil {
		return Unavailable
	}
	if !ok {
		f.otp.left--
		return Denied
	}
	switch f.step {
	case SMS:
		f.smsOK = true
		if f.req.Purpose == Phone {
			f.step = Edit
		} else {
			f.step = Mail
			f.dest = ""
		}
	case Mail:
		f.mailOK = true
		switch f.req.Purpose {
		case Login:
			f.step = PIN
		case Signup, Replace:
			f.step = Profile
		case Email, OpenPIN, ErasePIN:
			f.step = Edit
		default:
			return Denied
		}
	default:
		return Denied
	}
	f.otp = challenge{}
	f.sends = 0
	return nil
}
