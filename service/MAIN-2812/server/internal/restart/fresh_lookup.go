package restart

import (
	"context"
	"database/sql"

	a "ultratel.local/chat/internal/access"
	c "ultratel.local/chat/internal/chatcore"
)

// OrderEvidence carries independent observations for the exact original
// command in one read-only snapshot. Never serialize this privileged data.
type OrderEvidence struct {
	Original      a.Request
	Current       a.Scope
	Remote, Erase string
	State         Locked
}

func (e OrderEvidence) snapshot(req a.Request) (orderedSnapshot, error) {
	if e.Original != req {
		return orderedSnapshot{}, c.Unavailable
	}
	x := orderedSnapshot{original: e.Original, current: e.Current, state: e.State}
	switch e.Remote {
	case "absent":
		x.remote = remoteAbsent
	case "before":
		x.remote = beforeRemote
	case "after":
		x.remote = afterRemote
	case "unordered":
		x.remote = remoteUnordered
	default:
		return orderedSnapshot{}, c.Unavailable
	}
	switch e.Erase {
	case "current":
		x.erase = eraseCurrent
	case "before":
		x.erase = beforeEraseChange
	case "after":
		x.erase = afterEraseChange
	case "unproven":
		x.erase = eraseUnproven
	default:
		return orderedSnapshot{}, c.Unavailable
	}
	return x, nil
}

// FreshLookup belongs to a separate privileged trusted host. Read.Current
// must atomically verify the exact binding and fresh-only live head against
// the original issuance. Evidence must honor the deadline and use only the
// supplied read-only transaction, without preparation or rotation.
// Never serialize this capability or its observations.
type FreshLookup struct {
	Read     RecoveryLookup
	Evidence func(context.Context, *sql.Tx, RecoveryPin) (OrderEvidence, error)
}

type freshBridge struct {
	recoveryBridge
	evidence func(context.Context, *sql.Tx, RecoveryPin) (OrderEvidence, error)
}

type freshView struct {
	recoveryBridge
	evidence func(context.Context, *sql.Tx, RecoveryPin) (OrderEvidence, error)
}

func (b freshBridge) Fresh(p receiverPin, fn func(receiverFreshRead) error) error {
	if fn == nil || b.evidence == nil {
		return c.Unavailable
	}
	return b.recoveryBridge.Read(p, func(view receiverRead) error {
		r, ok := view.(recoveryBridge)
		if !ok || r.tx == nil || !r.Current(p) {
			return c.Unavailable
		}
		return fn(freshView{recoveryBridge: r, evidence: b.evidence})
	})
}

func (v freshView) Evidence(req a.Request) (orderedSnapshot, error) {
	if v.tx == nil || v.evidence == nil || req != v.pin.original || !v.Current(v.pin) {
		return orderedSnapshot{}, c.Unavailable
	}
	e, err := v.evidence(v.ctx, v.tx, v.q.Pin)
	if !v.Current(v.pin) || err != nil {
		return orderedSnapshot{}, c.Unavailable
	}
	return e.snapshot(req)
}

// Inspect classifies a fresh command without consuming authority or granting
// dispatch or admission. Never serialize the result. Only a verified commit
// carries the original stored receipt.
func (q FreshLookup) Inspect(ctx context.Context) (RecoveryRecord, error) {
	r := q.Read
	if ctx == nil || r.DB == nil || r.Current == nil || r.Verify == nil || r.Lookup == nil || q.Evidence == nil {
		return RecoveryRecord{}, c.Unavailable
	}
	if _, ok := ctx.Deadline(); !ok || ctx.Err() != nil {
		return RecoveryRecord{}, c.Unavailable
	}
	p := receiverPin{
		original:     r.Pin.Original,
		installation: r.Pin.Installation,
		issued:       r.Pin.Issued,
		binding:      r.Pin.Binding,
		authority:    r.Pin.Authority,
	}
	b := freshBridge{
		recoveryBridge: recoveryBridge{ctx: ctx, q: r, pin: p},
		evidence:       q.Evidence,
	}
	if !p.valid() || !b.Current(p) {
		return RecoveryRecord{}, c.Unavailable
	}
	result := lookupFreshOrdered(b)
	if !b.Current(p) {
		return RecoveryRecord{}, c.Unavailable
	}
	out := RecoveryRecord{Original: p.original}
	switch result.outcome {
	case receiverCommitted:
		out.State = "committed"
		out.Receipt = result.receipt
	case receiverTerminal:
		out.State = "stopped"
	case receiverLockUnknown:
		out.State = "lock_unknown"
	case receiverEligible:
		out.State = "eligible"
	default:
		return RecoveryRecord{}, c.Unavailable
	}
	return out, nil
}
