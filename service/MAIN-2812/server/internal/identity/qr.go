package identity

import "time"

type QR struct {
	req           Request
	binding       string
	grant         Owner
	approver      string
	decided, used bool
}

func CreateQR(at time.Time, r Request, binding string) (QR, error) {
	if at.IsZero() || !r.Platform.Desktop() || r.Purpose != Link || binding == "" || r.Device == "" || r.FlowID == "" || !at.Before(r.Until) {
		return QR{}, Denied
	}
	return QR{req: r, binding: binding}, nil
}

// Authorizer must validate a live, unlocked, phone session again on claim.
type PhoneAuthority interface {
	VerifyPhone(session, challenge, target, binding string) (Owner, Platform, error)
}

func (q *QR) DecideQR(at time.Time, session, binding string, approve bool, auth PhoneAuthority) error {
	if q.decided || q.used || at.IsZero() || !at.Before(q.req.Until) || q.binding != binding || session == "" || auth == nil {
		return Denied
	}
	o, p, err := auth.VerifyPhone(session, q.req.FlowID, q.req.Device, binding)
	if err != nil || !o.valid() || (p != "IP" && p != "AN") {
		return Denied
	}
	q.decided = true
	if !approve {
		q.used = true
		return nil
	}
	q.grant = o
	q.approver = session
	return nil
}
func (q *QR) Claim(at time.Time, target, binding string, auth PhoneAuthority) (Flow, error) {
	if !q.decided || q.used || !q.grant.valid() || q.binding != binding || q.req.Device != target || at.IsZero() || !at.Before(q.req.Until) || auth == nil {
		return Flow{}, Denied
	}
	o, p, err := auth.VerifyPhone(q.approver, q.req.FlowID, target, binding)
	if err != nil || q.grant != o || (p != "IP" && p != "AN") {
		return Flow{}, Denied
	}
	q.used = true
	return Flow{req: q.req, owner: o, step: PIN}, nil
}
