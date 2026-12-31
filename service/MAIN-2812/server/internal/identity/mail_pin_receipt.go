package identity

import "time"

// MatchesReceipt compares the original authenticated PIN flow to the
// durable successor. Applying Consume on a private copy issues no grant
// and cannot extend a completed challenge.
func (p MailPIN) MatchesReceipt(at time.Time, current Flow, consumed bool,
	owner Owner, platform Platform, device, flowID, challengeID, operation,
	installation, lifetime string) bool {
	before := p.record.flow
	if !p.Matches(at, before, owner, platform, device, flowID, challengeID, operation, installation, lifetime) {
		return false
	}
	if consumed && before.Consume(at, owner, device) != nil {
		return false
	}
	return before == current
}
