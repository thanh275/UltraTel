package access

import (
	"errors"
	"sync/atomic"
)

// CredentialMatch is supplied only by the protected credential authority.
// The authority verifies both policies for one signed operation. No client
// role, PIN, envelope or credential material is accepted by this adapter.
type CredentialMatch func(Scope, string) (open, erase bool, err error)

type pinClassifier struct {
	scope     Scope
	operation string
	eraseSet  bool
	verify    CredentialMatch
	used      atomic.Bool
}

func NewClassifier(scope Scope, operation string, eraseSet bool, verify CredentialMatch) Verifier {
	return &pinClassifier{scope: scope, operation: operation, eraseSet: eraseSet, verify: verify}
}

func (p *pinClassifier) ClassifyOnce(scope Scope, op string) (Role, error) {
	if p == nil || !p.used.CompareAndSwap(false, true) || !scope.Valid() || op == "" || scope != p.scope || op != p.operation || p.verify == nil {
		return Invalid, errors.New("invalid PIN authority")
	}
	verify := p.verify
	p.verify = nil
	open, erase, err := verify(scope, op)
	if err != nil || erase && (!p.eraseSet || open) {
		return Invalid, errors.New("ambiguous PIN authority")
	}
	if open {
		return UnlockRole, nil
	}
	if erase {
		return RestartRole, nil
	}
	return NoMatch, nil
}
