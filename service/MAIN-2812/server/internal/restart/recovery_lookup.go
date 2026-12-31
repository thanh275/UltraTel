package restart

import (
	"context"
	"database/sql"

	a "ultratel.local/chat/internal/access"
	c "ultratel.local/chat/internal/chatcore"
)

// RecoveryPin identifies the immutable command and its protected binding.
type RecoveryPin struct {
	Original                                 a.Request
	Installation, Issued, Binding, Authority string
}

// RecoveryRecord is an internal result, never a grant or raw transport payload.
// State is absent, committed or stopped. Only committed carries a receipt.
// Native delivery must recheck the binding, installation and pending command
// and resolve the durable receipt reference.
type RecoveryRecord struct {
	Original a.Request
	State    string
	Receipt  a.Receipt
}

// RecoveryLookup is supplied only by a trusted provider with an independent
// read-only database pool and authorization capabilities. Current atomically
// checks the exact pin and live head. Verify and Lookup use only the supplied
// transaction and must honor the context deadline.
type RecoveryLookup struct {
	Pin     RecoveryPin
	Current func(context.Context, RecoveryPin) bool
	Verify  func(context.Context, *sql.Tx, RecoveryPin) error
	Lookup  func(context.Context, *sql.Tx, RecoveryPin) (RecoveryRecord, error)
	DB      *sql.DB
}

type recoveryBridge struct {
	ctx context.Context
	q   RecoveryLookup
	pin receiverPin
	tx  *sql.Tx
}

func (b recoveryBridge) Pin() (receiverPin, error) {
	return b.pin, nil
}

func (b recoveryBridge) Current(p receiverPin) bool {
	return p == b.pin && b.ctx.Err() == nil &&
		b.q.Current(b.ctx, b.q.Pin) && b.ctx.Err() == nil
}

func (b recoveryBridge) Read(p receiverPin, fn func(receiverRead) error) error {
	if fn == nil || !b.Current(p) {
		return c.Unavailable
	}
	tx, err := b.q.DB.BeginTx(b.ctx, &sql.TxOptions{
		Isolation: sql.LevelSerializable,
		ReadOnly:  true,
	})
	if err != nil {
		return c.Unavailable
	}
	defer tx.Rollback()
	b.tx = tx
	if !b.Current(p) {
		return c.Unavailable
	}
	err = fn(b)
	if !b.Current(p) || err != nil {
		return c.Unavailable
	}
	if err := tx.Commit(); err != nil || !b.Current(p) {
		return c.Unavailable
	}
	return nil
}

func (b recoveryBridge) VerifyOrigin(req a.Request) error {
	if b.tx == nil || req != b.pin.original || !b.Current(b.pin) {
		return c.Unavailable
	}
	err := b.q.Verify(b.ctx, b.tx, b.q.Pin)
	if !b.Current(b.pin) || err != nil {
		return c.Unavailable
	}
	return nil
}

func (b recoveryBridge) Lookup(req a.Request) (orderedResult, error) {
	if b.tx == nil || req != b.pin.original || !b.Current(b.pin) {
		return orderedResult{}, c.Unavailable
	}
	r, err := b.q.Lookup(b.ctx, b.tx, b.q.Pin)
	if !b.Current(b.pin) || err != nil || r.Original != req {
		return orderedResult{}, c.Unavailable
	}
	out := orderedResult{request: r.Original, receipt: r.Receipt}
	switch r.State {
	case "absent":
		if r.Receipt != (a.Receipt{}) {
			return orderedResult{}, c.Unavailable
		}
		out.status = orderedAbsent
	case "committed":
		out.status = orderedCommitted
	case "stopped":
		out.status = orderedStopped
	default:
		return orderedResult{}, c.Unavailable
	}
	return out, nil
}

// Reconcile reads the original outcome without consuming authority or dispatching.
func (q RecoveryLookup) Reconcile(ctx context.Context) (RecoveryRecord, error) {
	if ctx == nil || q.DB == nil || q.Current == nil || q.Verify == nil || q.Lookup == nil {
		return RecoveryRecord{}, c.Unavailable
	}
	if _, ok := ctx.Deadline(); !ok || ctx.Err() != nil {
		return RecoveryRecord{}, c.Unavailable
	}
	p := receiverPin{
		original:     q.Pin.Original,
		installation: q.Pin.Installation,
		issued:       q.Pin.Issued,
		binding:      q.Pin.Binding,
		authority:    q.Pin.Authority,
	}
	result := recoverOrdered(recoveryBridge{ctx: ctx, q: q, pin: p})
	r := RecoveryRecord{Original: p.original, Receipt: result.receipt}
	switch result.outcome {
	case receiverCommitted:
		r.State = "committed"
	case receiverTerminal:
		r.State = "stopped"
	case receiverAbsent:
		r.State = "absent"
	default:
		return RecoveryRecord{}, c.Unavailable
	}
	return r, nil
}
