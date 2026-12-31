package access

// A4 seam: there is no database mutation in this package. No phone, PIN or content.
type Request struct {
	Scope     Scope
	Operation string
}
type Order uint8

const (
	Unknown Order = iota
	ProvenEligible
	ProvenLate
)

type Receipt struct {
	Original                  Request
	NewAccount                string
	NewGeneration, CutoverSeq uint64
}
type Outcome uint8

const (
	Hold Outcome = iota
	Reject
	ReadyForA4
	AlreadyCommitted
)

// VerifyOrigin must authenticate immutable request identity, including retries after
// cutover; CheckOrder must also check eligibility and policy changes. An uncertain
// answer must not become permission. A receipt is not an unlock grant.
type Journal interface {
	VerifyOrigin(Request) error
	Lookup(Request) (Receipt, bool, error)
	CheckOrder(Request) (Order, error)
}

func ResolveRestart(req Request, store Journal) (Outcome, Receipt) {
	none := Receipt{}
	if !req.Scope.Valid() || req.Operation == "" {
		return Reject, none
	}
	if store == nil {
		return Hold, none
	}
	if store.VerifyOrigin(req) != nil {
		return Reject, none
	}
	r, found, err := store.Lookup(req)
	if err != nil {
		return Hold, none
	}
	if found {
		if r.Original != req || r.NewAccount == "" || r.NewAccount == req.Scope.Account || r.NewGeneration == 0 || r.CutoverSeq == 0 {
			return Hold, none
		}
		return AlreadyCommitted, r
	}
	order, err := store.CheckOrder(req)
	if err != nil {
		return Hold, none
	}
	switch order {
	case ProvenEligible:
		return ReadyForA4, none
	case ProvenLate:
		return Reject, none
	default:
		return Hold, none
	}
}
