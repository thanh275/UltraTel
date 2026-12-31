package control

import (
	"time"

	"ultratel.local/chat/internal/devices"
	"ultratel.local/chat/internal/identity"
)

type EditRecord struct {
	Request identity.Request
	Grant   identity.Grant
	Scope   identity.Binding
	Flow    identity.Flow
}

type EditBegin struct {
	FreshUnlockPIN func(time.Time, devices.Ticket, identity.Request, string) (identity.Grant, error)
	ChallengeID    string
	Limits         identity.Limits
	Budget         identity.Budget
}

type EditFinish struct {
	Record     EditRecord
	Binding    identity.Binding
	OTP        identity.OTPAuthority
	Enrollment identity.EnrollmentAuthority
}

type EditInput struct {
	Registry devices.Registry
	Actor    devices.Ticket
	At       time.Time
	Request  identity.Request
	Target   string
	Begin    *EditBegin
	Finish   *EditFinish
}

type EditWrite struct {
	Create  *EditRecord
	Queue   *identity.Dispatch
	Attempt *identity.Flow
	Commit  *Mutation
}

// TransactEdit resolves a unique operation from trusted server state and calls
// the callback once under lock with an isolated registry and exactly one phase.
// Authenticate the ticket, enforce fresh unlock-only PIN proofs and budgets
// (never erase-role proofs), and bind proofs to the exact request and target.
// Enforce unique flows/challenges and consistent immutable records on finish.
// Atomically create and queue, update only attempts, or consume and commit.
// Validate enrollment, device/session revisions and rotations, and commit all
// reservations, proof consumption, operation deduplication and outbox effects
// together. Roll back on error and reject replay without repeating effects.
type EditAdapter interface {
	TransactEdit(string, func(EditInput) (EditWrite, error)) error
}

type editProof struct {
	identity.OTPAuthority
	wrong bool
}

func (p *editProof) VerifyOnce(b identity.Binding) (bool, error) {
	ok, err := p.OTPAuthority.VerifyOnce(b)
	p.wrong = err == nil && !ok
	return ok, err
}

func AccountEdit(adapter EditAdapter, operationID string) error {
	if adapter == nil { return identity.Unavailable }
	if operationID == "" { return identity.Denied }
	calls, denied := 0, false
	err := adapter.TransactEdit(operationID, func(x EditInput) (EditWrite, error) {
		var zero EditWrite
		calls++
		if calls != 1 { return zero, identity.Unavailable }
		s := Snapshot{Registry: x.Registry}
		a, r, at := x.Actor, x.Request, x.At
		b, f := x.Begin, x.Finish
		m, ok := s.Registry.Machines[r.Device]
		if (b == nil) == (f == nil) || at.IsZero() || !at.Before(r.Until) || !s.Registry.Authorize(a, at) ||
			r.FlowID == "" || r.Device == "" || r.Device != a.Scope.Device || !ok || m.ID != r.Device ||
			m.Info.Platform != r.Platform || m.Session != a.Session || m.Epoch != a.Epoch || a.Session == "" || a.Epoch == 0 {
			return zero, identity.Denied
		}
		scope := identity.Binding{FlowID: r.FlowID, Device: r.Device, Purpose: r.Purpose, Channel: identity.Mail, DestinationRef: x.Target}
		switch r.Purpose {
		case identity.Phone:
			scope.Channel = identity.SMS
		case identity.Email:
		case identity.OpenPIN, identity.ErasePIN:
			scope.DestinationRef = s.Registry.Owner.MailRef
		default:
			return zero, identity.Denied
		}
		if scope.DestinationRef == "" { return zero, identity.Denied }
		var g identity.Grant
		if b != nil {
			if b.FreshUnlockPIN == nil { return zero, identity.Unavailable }
			var err error
			g, err = b.FreshUnlockPIN(at, a, r, x.Target)
			if err != nil { return zero, err }
		} else {
			if f.Record.Request != r { return zero, identity.Denied }
			g = f.Record.Grant
		}
		if g.Owner != s.Registry.Owner || g.Device != r.Device || g.Session != a.Session || g.Epoch != a.Epoch ||
			g.Purpose != r.Purpose || g.FlowID != r.FlowID || !g.Until.Equal(r.Until) || g.Target != x.Target {
			return zero, identity.Denied
		}
		if b != nil {
			flow, err := identity.BeginEdit(at, r, g)
			if err != nil { return zero, err }
			scope.ChallengeID = b.ChallengeID
			d, err := flow.Issue(at, scope.Channel, b.ChallengeID, b.Limits, b.Budget)
			if err != nil { return zero, err }
			if d.Scope != scope { return zero, identity.Denied }
			return EditWrite{Create: &EditRecord{r, g, scope, flow}, Queue: &d}, nil
		}
		s.Flow = f.Record.Flow
		scope.ChallengeID = f.Record.Scope.ChallengeID
		if scope.ChallengeID == "" || f.Record.Scope != scope || f.Binding != scope ||
			s.Flow.Step() != scope.Channel || !s.Flow.MatchesDevice(r.Device, r.Platform) {
			return zero, identity.Denied
		}
		if f.OTP == nil { return zero, identity.Unavailable }
		proof := &editProof{OTPAuthority: f.OTP}
		if err := s.Flow.Check(at, scope, proof); err != nil {
			if err != identity.Denied || !proof.wrong { return zero, err }
			denied = true
			return EditWrite{Attempt: &s.Flow}, nil
		}
		if s.Flow.Step() != identity.Edit { return zero, identity.Denied }
		mutation, err := CommitEdit(s, a, g, at, f.Enrollment)
		if err != nil { return zero, err }
		return EditWrite{Commit: &mutation}, nil
	})
	if err != nil { return err }
	if calls != 1 { return identity.Unavailable }
	if denied { return identity.Denied }
	return nil
}
