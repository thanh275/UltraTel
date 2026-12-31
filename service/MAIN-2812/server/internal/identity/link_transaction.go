package identity

import "time"

type LinkAction uint8

const (
	LinkCreate LinkAction = iota + 1
	LinkDecide
	LinkClaim
)

type LinkState struct {
	QR            QR
	TargetSession string
}

type LockedLink struct {
	Action                      LinkAction
	At                          time.Time
	Request                     Request
	Challenge, Binding          string
	TargetSession               string
	CallerSession, CallerDevice string
	CallerPlatform              Platform
	Approve                     bool
	Current                     *LinkState
	Owner                       Owner
	Phones                      PhoneAuthority
}

// LinkAdapter serializes the operation, flow, authenticated target session and
// phone authorization. It rejects replay and supplies canonical time, verified
// caller identity and a freshly locked owner. Current is nil only for an unused
// flow ID. Phones verifies live unlocked sessions under the same locks.
// Invoke apply once and atomically commit the operation, returned QR state and
// optional PIN flow on success. Roll back on error and expose no secrets.
type LinkAdapter interface {
	TransactLink(operationID string, apply func(LockedLink) (LinkState, *Flow, error)) error
}

func RunLink(adapter LinkAdapter, operationID string) error {
	if adapter == nil || operationID == "" {
		return Denied
	}
	if err := adapter.TransactLink(operationID, applyLink); err != nil {
		return Denied
	}
	return nil
}

type decidingPhone struct {
	auth     PhoneAuthority
	session  string
	platform Platform
}

func (a decidingPhone) VerifyPhone(session, challenge, target, binding string) (owner Owner, platform Platform, err error) {
	if session != a.session {
		return owner, platform, Denied
	}
	o, p, err := a.auth.VerifyPhone(session, challenge, target, binding)
	if err != nil || p != a.platform {
		return owner, platform, Denied
	}
	return o, p, nil
}

func applyLink(s LockedLink) (LinkState, *Flow, error) {
	r := s.Request
	if s.At.IsZero() || !s.At.Before(r.Until) || r.Purpose != Link || !r.Platform.Desktop() ||
		r.FlowID == "" || r.FlowID != s.Challenge || r.Device == "" || s.Binding == "" ||
		s.TargetSession == "" || s.CallerSession == "" || s.CallerDevice == "" {
		return LinkState{}, nil, Denied
	}
	switch s.Action {
	case LinkCreate, LinkClaim:
		if s.CallerSession != s.TargetSession || s.CallerPlatform != r.Platform || s.CallerDevice != r.Device {
			return LinkState{}, nil, Denied
		}
	case LinkDecide:
		if s.CallerSession == s.TargetSession || s.CallerDevice == r.Device ||
			(s.CallerPlatform != "IP" && s.CallerPlatform != "AN") {
			return LinkState{}, nil, Denied
		}
	default:
		return LinkState{}, nil, Denied
	}
	if s.Action == LinkCreate {
		if s.Current != nil {
			return LinkState{}, nil, Denied
		}
		q, err := CreateQR(s.At, r, s.Binding)
		if err != nil {
			return LinkState{}, nil, Denied
		}
		return LinkState{QR: q, TargetSession: s.CallerSession}, nil, nil
	}
	if s.Current == nil || s.Current.TargetSession != s.TargetSession || s.Phones == nil ||
		s.Current.QR.req != r || s.Current.QR.binding != s.Binding {
		return LinkState{}, nil, Denied
	}
	next := *s.Current
	if s.Action == LinkDecide {
		auth := decidingPhone{s.Phones, s.CallerSession, s.CallerPlatform}
		if err := next.QR.DecideQR(s.At, s.CallerSession, s.Binding, s.Approve, auth); err != nil {
			return LinkState{}, nil, Denied
		}
		return next, nil, nil
	}
	flow, err := next.QR.Claim(s.At, s.CallerDevice, s.Binding, s.Phones)
	if err != nil || !next.QR.used || next.QR.grant != s.Owner ||
		!flow.CanEnterPIN(s.At, s.Owner, s.CallerDevice) || !flow.MatchesDevice(s.CallerDevice, s.CallerPlatform) {
		return LinkState{}, nil, Denied
	}
	return next, &flow, nil
}
