package restart

import (
	a "ultratel.local/chat/internal/access"
	c "ultratel.local/chat/internal/chatcore"
	s "ultratel.local/chat/snapshot"
)

type orderedStatus uint8

const (
	orderedAbsent orderedStatus = iota + 1
	orderedCommitted
	orderedStopped
)

type orderedResult struct {
	status  orderedStatus
	request a.Request
	receipt a.Receipt
}

type remoteOrder uint8

const (
	remoteAbsent remoteOrder = iota + 1
	beforeRemote
	afterRemote
	remoteUnordered
)

type eraseOrder uint8

const (
	eraseCurrent eraseOrder = iota + 1
	beforeEraseChange
	afterEraseChange
	eraseUnproven
)

// Both orders concern the authenticated original command, not a rewritten
// request. The authority binds them to the same installation and locked state.
type orderedSnapshot struct {
	original a.Request
	current  a.Scope
	remote   remoteOrder
	erase    eraseOrder
	state    Locked
}

// A revoked machine can act only through the exact signed fresh login
// that observed it in this state. A new revocation or policy change
// cannot acquire that authority from an unrelated or historical intent.
func (x orderedSnapshot) actorCurrent(req a.Request) bool {
	m := x.state.Registry.Machines[req.Scope.Device]
	if x.state.prior == nil {
		return !m.Revoked
	}
	return x.current == req.Scope && x.remote == remoteAbsent && x.erase == eraseCurrent &&
		x.state.prior.matches(req, x.state.Registry)
}

// VerifyOrigin checks the immutable command, source, installation and original
// erase authorization, including retries after retirement. It must not require
// the original generation to remain current.
//
// Lookup distinguishes authoritative absence from failure and returns both
// kinds of durable terminal result. Conflicting records are an error.
//
// LockOrdered supplies independent remote-lock and erase-change evidence.
// A beforeEraseChange finding must prove eligibility under the original epoch.
// Neither an epoch difference nor a local timestamp establishes eligibility.
//
// StopLocked persists the terminal command and invalidates only its bound
// device session, retaining the remote lock. It never admits a device.
type orderedTx interface {
	VerifyOrigin(a.Request) error
	Lookup(a.Request) (orderedResult, error)
	LockOrdered(a.Request) (orderedSnapshot, error)
	StopLocked(a.Request, a.Scope) error
	Prepare(Rotation) error
	Fence(s.Tomb) error
	Apply(Plan) error
}

// Once serializes the original operation and generation with policy changes.
// It invokes the callback once, rolls back every effect on error, and returns
// the durable result only after commit. Apply atomically includes the receipt,
// all domain effects, outbox and fence. No cached result bypasses verification.
type orderedStore interface {
	Once(a.Request, func(orderedTx) (orderedResult, error)) (orderedResult, error)
}

func validOrderedResult(req a.Request, result orderedResult) bool {
	if result.request != req {
		return false
	}
	switch result.status {
	case orderedStopped:
		return result.receipt == (a.Receipt{})
	case orderedCommitted:
		r := result.receipt
		next, err := c.Next(req.Scope.Generation)
		return err == nil &&
			r.Original == req &&
			r.NewAccount != "" &&
			r.NewAccount != req.Scope.Account &&
			r.NewGeneration == next &&
			r.CutoverSeq != 0
	default:
		return false
	}
}

func resolveOrdered(tx orderedTx, req a.Request) (orderedResult, error) {
	none := orderedResult{}
	if tx == nil {
		return none, c.Unavailable
	}
	if err := tx.VerifyOrigin(req); err != nil {
		return none, err
	}

	previous, err := tx.Lookup(req)
	if err != nil {
		return none, err
	}
	switch previous.status {
	case orderedCommitted, orderedStopped:
		if !validOrderedResult(req, previous) {
			return none, c.Stale
		}
		return previous, nil
	case orderedAbsent:
		if previous.request != req || previous.receipt != (a.Receipt{}) {
			return none, c.Stale
		}
	default:
		return none, c.Unavailable
	}

	x, err := tx.LockOrdered(req)
	if err != nil {
		return none, err
	}
	original := req.Scope
	current := x.current
	reg := x.state.Registry
	dev, ok := reg.Machines[original.Device]
	if x.original != req || !current.Valid() ||
		current.Account != original.Account ||
		current.Generation != original.Generation ||
		current.Device != original.Device ||
		current != reg.Scope(original.Device) ||
		current.PinEpoch < original.PinEpoch ||
		!ok || dev.ID != original.Device || !x.actorCurrent(req) {
		return none, c.Stale
	}

	// R2.1 takes precedence over erase-change evidence.
	switch x.remote {
	case remoteAbsent:
		if dev.Remote {
			return none, c.Denied
		}
	case beforeRemote:
		if !dev.Remote {
			return none, c.Stale
		}
	case afterRemote:
		if !dev.Remote {
			return none, c.Stale
		}
		return none, c.Denied
	case remoteUnordered:
		if !dev.Remote {
			return none, c.Stale
		}
		if err := tx.StopLocked(req, current); err != nil {
			return none, err
		}
		return orderedResult{status: orderedStopped, request: req}, nil
	default:
		return none, c.Unavailable
	}

	// R2.2 B requires affirmative evidence even without an epoch change.
	switch x.erase {
	case eraseCurrent:
		if current.PinEpoch != original.PinEpoch {
			return none, c.Stale
		}
	case beforeEraseChange:
		if current.PinEpoch <= original.PinEpoch {
			return none, c.Stale
		}
	case afterEraseChange:
		return none, c.Denied
	case eraseUnproven:
		return none, c.Unavailable
	default:
		return none, c.Unavailable
	}

	// Cutover validates the current registry. Its execution scope is not
	// evidence of the original command and must not replace its identity.
	execution := req
	execution.Scope = current
	x.state.precedesRemote = x.remote == beforeRemote
	plan, err := Cutover(execution, x.state)
	if err != nil {
		return none, err
	}
	if plan.Receipt.Original != execution ||
		plan.Rotation.Request != execution ||
		plan.Old.ID != original.Account ||
		plan.Old.Generation != original.Generation ||
		plan.Receipt.CutoverSeq != x.state.Seq {
		return none, c.Stale
	}
	plan.Receipt.Original = req
	plan.Rotation.Request = req

	result := orderedResult{
		status:  orderedCommitted,
		request: req,
		receipt: plan.Receipt,
	}
	if !validOrderedResult(req, result) {
		return none, c.Stale
	}
	if err := tx.Prepare(plan.Rotation); err != nil {
		return none, err
	}
	if err := tx.Fence(plan.Ledger); err != nil {
		return none, err
	}
	if err := tx.Apply(plan); err != nil {
		return none, err
	}
	return result, nil
}

func commitOrdered(db orderedStore, req a.Request) (orderedResult, error) {
	none := orderedResult{}
	if db == nil {
		return none, c.Unavailable
	}
	if !req.Scope.Valid() || req.Operation == "" {
		return none, c.Denied
	}

	var expected orderedResult
	called := false
	duplicate := false
	result, err := db.Once(req, func(tx orderedTx) (orderedResult, error) {
		if called {
			duplicate = true
			return none, c.Unavailable
		}
		called = true
		out, err := resolveOrdered(tx, req)
		if err != nil {
			return none, err
		}
		if !validOrderedResult(req, out) {
			return none, c.Unavailable
		}
		expected = out
		return out, nil
	})
	if err != nil {
		return none, err
	}
	if !called || duplicate || result != expected || !validOrderedResult(req, result) {
		return none, c.Unavailable
	}
	return result, nil
}
