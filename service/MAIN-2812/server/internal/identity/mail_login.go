// N: server/internal/identity/mail_login.go
package identity

import "time"

type mailAction uint8

const (
	mailBegin mailAction = iota + 1
	mailResend
	mailVerify
)

// Constructed only by the protected caller, never decoded from a client.
type mailRequest struct {
	action      mailAction
	operation   string
	request     Request
	owner       Owner
	challengeID string
}

// The transaction supplies canonical time, current owner, authenticated
// device binding and policy. Proof and budget are transaction-scoped.
type mailSnapshot struct {
	at       time.Time
	owner    Owner
	device   string
	platform Platform
	eligible bool
	exists   bool
	flow     Flow
	limits   Limits
	budget   Budget
	proof    OTPAuthority
}

type mailMutation struct {
	next     Flow
	dispatch Dispatch
	outcome  error
}

type mailReceipt struct {
	key       mailRequest
	committed bool
	outcome   error
	dispatch  Dispatch
	current   mailSnapshot
}

// once locks the flow and owner, binds operation uniquely to the entire
// request and returns an existing receipt only for an identical request.
// A callback error aborts. A mutation outcome is NOT a callback error:
// persist next, including spent attempts, budget, proof consumption,
// dispatch reservation and receipt in one atomic commit.
// Never reuse flow or challenge IDs. Bind VerifyOnce to this operation.
// On delivery, including replay, reload the committed flow, canonical
// time, owner and live device binding; reject revoked or ended lifetimes.
type mailUnit interface {
	once(mailRequest, func(mailSnapshot) (mailMutation, error)) (mailReceipt, error)
}

func (q mailRequest) valid() bool {
	r := q.request
	return q.operation != "" && q.challengeID != "" &&
		r.FlowID != "" && r.Device != "" && !r.Until.IsZero() &&
		r.Purpose == Login && (r.Platform == "IP" || r.Platform == "AN") &&
		q.owner.valid() && r.PhoneRef == q.owner.PhoneRef &&
		(q.action == mailBegin || q.action == mailResend || q.action == mailVerify)
}

func (q mailRequest) binding() Binding {
	return Binding{
		FlowID:         q.request.FlowID,
		Device:         q.request.Device,
		DestinationRef: q.owner.MailRef,
		ChallengeID:    q.challengeID,
		Purpose:        Login,
		Channel:        Mail,
	}
}

func (q mailRequest) live(s mailSnapshot) error {
	if s.at.IsZero() {
		return Unavailable
	}
	if !s.at.Before(q.request.Until) {
		return Expired
	}
	if s.owner != q.owner {
		return Stale
	}
	if !s.eligible || s.device != q.request.Device || s.platform != q.request.Platform {
		return Denied
	}
	return nil
}

func (q mailRequest) matches(f Flow, s mailSnapshot) bool {
	r := f.req
	return f.valid(s.at) && f.owner == s.owner &&
		r.FlowID == q.request.FlowID && r.Purpose == Login &&
		r.PhoneRef == q.request.PhoneRef && r.Until.Equal(q.request.Until) &&
		f.MatchesDevice(s.device, s.platform) && f.dest == s.owner.MailRef
}

func (q mailRequest) apply(s mailSnapshot) (mailMutation, error) {
	if err := q.live(s); err != nil {
		return mailMutation{}, err
	}

	var f Flow
	if q.action == mailBegin {
		if s.exists {
			return mailMutation{}, Stale
		}
		var err error
		f, err = Start(s.at, q.request, s.owner)
		if err != nil {
			return mailMutation{}, err
		}
	} else {
		if !s.exists {
			return mailMutation{}, Stale
		}
		f = s.flow
	}
	if !q.matches(f, s) || f.Step() != Mail || f.mailOK {
		return mailMutation{}, Stale
	}

	if q.action == mailVerify {
		b := q.binding()
		if f.otp.binding != b {
			return mailMutation{}, Denied
		}
		before := f.otp.left
		err := f.Check(s.at, b, s.proof)
		if err != nil {
			if err == Denied && before > 0 && f.otp.left == before-1 {
				return mailMutation{next: f, outcome: Denied}, nil
			}
			return mailMutation{}, err
		}
		if !q.matches(f, s) || !f.CanEnterPIN(s.at, s.owner, s.device) {
			return mailMutation{}, Stale
		}
		return mailMutation{next: f}, nil
	}

	d, err := f.Issue(s.at, Mail, q.challengeID, s.limits, s.budget)
	if err != nil {
		return mailMutation{}, err
	}
	if d.Scope != q.binding() || !s.at.Before(d.Expires) ||
		d.Expires.After(q.request.Until) || !s.at.Before(d.Retry) {
		return mailMutation{}, Stale
	}
	return mailMutation{next: f, dispatch: d}, nil
}

// Only a committed verification can return a PIN-stage flow.
// Dispatch is an internal reservation, never a client response.
func mailLogin(tx mailUnit, q mailRequest) (Dispatch, Flow, error) {
	if tx == nil {
		return Dispatch{}, Flow{}, Unavailable
	}
	if !q.valid() {
		return Dispatch{}, Flow{}, Denied
	}

	receipt, err := tx.once(q, q.apply)
	if err != nil {
		return Dispatch{}, Flow{}, err
	}
	if !receipt.committed {
		return Dispatch{}, Flow{}, Unavailable
	}
	if receipt.key != q {
		return Dispatch{}, Flow{}, Stale
	}
	s := receipt.current
	if err := q.live(s); err != nil {
		return Dispatch{}, Flow{}, err
	}
	if !s.exists || !q.matches(s.flow, s) {
		return Dispatch{}, Flow{}, Stale
	}
	if receipt.outcome != nil {
		return Dispatch{}, Flow{}, receipt.outcome
	}

	f := s.flow
	if q.action == mailVerify {
		if receipt.dispatch != (Dispatch{}) ||
			!f.CanEnterPIN(s.at, s.owner, s.device) {
			return Dispatch{}, Flow{}, Stale
		}
		return Dispatch{}, f, nil
	}

	d := receipt.dispatch
	if f.Step() != Mail || f.mailOK || d.Scope != q.binding() ||
		f.otp.binding != d.Scope || !f.otp.expires.Equal(d.Expires) ||
		!f.otp.retry.Equal(d.Retry) || d.Expires.After(q.request.Until) {
		return Dispatch{}, Flow{}, Stale
	}
	if !s.at.Before(d.Expires) {
		return Dispatch{}, Flow{}, Expired
	}
	return d, Flow{}, nil
}
