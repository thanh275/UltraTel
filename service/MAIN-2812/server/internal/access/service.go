package access

import "time"

// Scope is loaded from the canonical account/device store, never from a client claim.
type Scope struct {
	Account, Device      string
	Generation, PinEpoch uint64
}

func (s Scope) Valid() bool {
	return s.Account != "" && s.Device != "" && s.Generation != 0 && s.PinEpoch != 0
}

type Attempt struct {
	Account, Device string
	Generation      uint64
	Failures        uint64
	Until           time.Time
	// RevokedFailureAt is the protected server observation in UTC microseconds.
	// Omit it for legacy attempts and active devices. Never a session grant.
	RevokedFailureAt int64 `json:",omitempty"`
}

func (a Attempt) For(s Scope) bool {
	return s.Valid() && a.Account == s.Account && a.Device == s.Device && a.Generation == s.Generation
}

type Status uint8

const (
	Unavailable Status = iota
	RemoteLocked
	Timed
	Stale
	Wrong
	Open
	Restart
)

type Role uint8

const (
	Invalid Role = iota
	NoMatch
	UnlockRole
	RestartRole
)

// This is an internal trusted verification service. It must bind proof to scope,
// operation and current policy. It is never replaced by a client-provided role.
type Verifier interface {
	ClassifyOnce(Scope, string) (Role, error)
}
type State struct {
	Scope                     Scope
	Attempts                  Attempt
	Remote, Revoked, EraseSet bool
}
type Decision struct {
	Status   Status
	Attempts Attempt
	Notify   bool
}

func (s State) Block(at time.Time) Status {
	if s.Revoked || !s.Attempts.For(s.Scope) || at.IsZero() || s.Attempts.RevokedFailureAt < 0 ||
		s.Attempts.RevokedFailureAt > 0 && at.Before(time.UnixMicro(s.Attempts.RevokedFailureAt)) {
		return Stale
	}
	if s.Remote {
		return RemoteLocked
	}
	if at.Before(s.Attempts.Until) {
		return Timed
	}
	return Open
}

// FailedDecision reconstructs only a denial from a locked gate. It does
// not classify proofs or grant access. Both the evaluator and the writer
// must use the same server time, threshold and penalty.
func (s State) FailedDecision(at time.Time) Decision {
	if s.Block(at) != Open || s.Attempts.Failures >= 1<<63-1 {
		return Decision{}
	}
	a := s.Attempts
	a.Failures++
	n := a.Failures
	var penalty time.Duration
	switch {
	case n >= 15:
		penalty = 30 * time.Minute
	case n == 10:
		penalty = 5 * time.Minute
	case n == 5:
		penalty = time.Minute
	}
	a.Until = time.Time{}
	if penalty > 0 {
		a.Until = at.Add(penalty)
	}
	return Decision{Wrong, a, n <= 2 || penalty > 0}
}

// The caller persists *all* wrong attempts, including failures with no warning.
func EvaluateGate(s State, at time.Time, operation string, proof Verifier) Decision {
	d := Decision{Attempts: s.Attempts}
	if block := s.Block(at); block != Open {
		d.Status = block
		return d
	}
	if proof == nil || operation == "" {
		return d
	}
	role, err := proof.ClassifyOnce(s.Scope, operation)
	if err != nil {
		return d
	}
	switch role {
	case NoMatch:
		return s.FailedDecision(at)
	case RestartRole:
		if !s.EraseSet {
			return d
		}
		d.Status = Restart
	case UnlockRole:
		d.Status = Open
		d.Attempts.Failures = 0
		d.Attempts.Until = time.Time{}
	default:
		return d
	}
	return d
}
