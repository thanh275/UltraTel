package identity

import "time"

// RegistrationDestination exposes only the verified mail reference for the
// exact, live mobile application. In particular, a second approval attempt
// cannot select a different candidate or turn a replacement into a signup.
func (f Flow) RegistrationDestination(q Request, o Owner, at time.Time) (string, error) {
	if !validFlowRecord(q.FlowID, f) || !f.valid(at) || !f.MatchesRegistration(q.FlowID) ||
		f.req != q || f.owner != o || f.dest == "" {
		return "", Denied
	}
	return f.dest, nil
}

// IsRegistrationStep checks the exact opaque transition computed by
// CompleteRegistration. A repeat while still pending is read-only on the
// flow and must preserve the original reviewed candidate.
func (f Flow) IsRegistrationStep(next Flow, candidate Registration, pending bool, at time.Time) bool {
	if _, err := f.RegistrationDestination(f.req, f.owner, at); err != nil ||
		!validFlowRecord(f.req.FlowID, next) || f.step == Pending && f.candidate != candidate {
		return false
	}
	// A direct completion retains no profile on the flow. Check the
	// original proposed candidate against the same canonical shape as
	// a pending transition before comparing that terminal state.
	if candidate == (Registration{}) {
		return false
	}
	proposal := f
	proposal.step, proposal.candidate = Pending, candidate
	if !validFlowRecord(f.req.FlowID, proposal) {
		return false
	}
	expected := f
	if pending {
		expected.step, expected.candidate = Pending, candidate
	} else {
		expected.step = Done
	}
	return next == expected && (f == next || advancesFlow(at, f, next))
}
