package restart

import (
	"context"
	"database/sql"

	a "ultratel.local/chat/internal/access"
	c "ultratel.local/chat/internal/chatcore"
	s "ultratel.local/chat/snapshot"
)

// DispatchSQL belongs only to the trusted supervisor after a separate durable
// fresh -> dispatched CAS. Current atomically checks the exact pin and live head.
// Consume must atomically burn the single issuance on a separate connection
// before dispatch SQL, even if its response is lost. Never reissue or retry.
// Open binds all row operations to the supplied transaction, context and pin.
type DispatchSQL struct {
	Pin     RecoveryPin
	DB      *sql.DB
	Current func(context.Context, RecoveryPin) bool
	Consume func(context.Context, RecoveryPin) (string, error)
	Open    func(context.Context, *sql.Tx, RecoveryPin) (DispatchRows, error)
}

// DispatchRows must honor cancellation and use only the supplied transaction
// and context. Authorize verifies the exact consumed token, pin and dispatched
// head under a lock serializing with revocation through commit. All operations
// use the canonical original. StopLocked persists the terminal outcome and
// invalidates only the bound session. Apply includes the durable receipt, all
// domain effects, outbox and fence atomically with preparation and rotation.
type DispatchRows interface {
	Authorize(string) error
	VerifyOrigin(a.Request) error
	Lookup(a.Request) (RecoveryRecord, error)
	Lock(a.Request) (OrderEvidence, error)
	StopLocked(a.Request, a.Scope) error
	Prepare(Rotation) error
	Fence(s.Tomb) error
	Apply(Plan) error
	// BeforeCommit is mandatory even through a decorating row provider.
	// It checks this transaction and pin after the last supervisor callback.
	BeforeCommit(*sql.Tx, RecoveryPin) error
}

type dispatchBridge struct {
	ctx      context.Context
	q        DispatchSQL
	pin      receiverPin
	consumed bool
}

func (b *dispatchBridge) Pin() (receiverPin, error) {
	return b.pin, nil
}

func (b *dispatchBridge) Current(p receiverPin) bool {
	return p == b.pin && b.ctx.Err() == nil &&
		b.q.Current(b.ctx, b.q.Pin) && b.ctx.Err() == nil
}

func (b *dispatchBridge) Consume(p receiverPin) (receiverPermit, receiverTransaction, error) {
	if b.consumed || !p.valid() || !b.Current(p) {
		return receiverPermit{}, nil, c.Unavailable
	}
	b.consumed = true
	token, err := b.q.Consume(b.ctx, b.q.Pin)
	if err != nil || token == "" || !b.Current(p) {
		return receiverPermit{}, nil, c.Unavailable
	}
	permit := receiverPermit{pin: p, once: token}
	return permit, &dispatchTransaction{bridge: b, permit: permit}, nil
}

type dispatchTransaction struct {
	bridge *dispatchBridge
	permit receiverPermit
	used   bool
}

func (t *dispatchTransaction) OnceAuthorized(
	p receiverPermit,
	fn func(receiverAuthorizedTx) (orderedResult, error),
) (orderedResult, error) {
	none := orderedResult{}
	b := t.bridge
	if t.used || fn == nil || b == nil || p != t.permit || p.once == "" ||
		!p.pin.valid() || !b.Current(p.pin) {
		return none, c.Unavailable
	}
	t.used = true
	tx, err := b.q.DB.BeginTx(b.ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return none, c.Unavailable
	}
	defer tx.Rollback()
	if !b.Current(p.pin) {
		return none, c.Unavailable
	}
	rows, err := b.q.Open(b.ctx, tx, b.q.Pin)
	if err != nil || rows == nil || !b.Current(p.pin) {
		return none, c.Unavailable
	}
	lease := &dispatchLease{bridge: b, permit: p, rows: rows, stage: dispatchAuthorize}
	result, err := fn(lease)
	lease.rows = nil
	if err != nil || lease.stage != dispatchDone || result != lease.expected ||
		!validOrderedResult(p.pin.original, result) || !b.Current(p.pin) {
		return none, c.Unavailable
	}
	// Current may take longer than the ticket. No callback may intervene
	// between the row provider's last database clock check and Commit.
	if rows.BeforeCommit(tx, b.q.Pin) != nil || lease.stage != dispatchDone {
		return none, c.Unavailable
	}
	if err := tx.Commit(); err != nil || !b.Current(p.pin) {
		return none, c.Unavailable
	}
	return result, nil
}

type dispatchStage uint8

const (
	dispatchInvalid dispatchStage = iota
	dispatchAuthorize
	dispatchVerify
	dispatchLookup
	dispatchLock
	dispatchStop
	dispatchPrepare
	dispatchFence
	dispatchApply
	dispatchDone
)

type dispatchLease struct {
	bridge   *dispatchBridge
	permit   receiverPermit
	rows     DispatchRows
	stage    dispatchStage
	current  a.Scope
	expected orderedResult
}

// Consume each step before calling the provider. A failed or repeated step
// invalidates the synchronous lease and prevents commit.
func (l *dispatchLease) enter(stage dispatchStage, req a.Request) bool {
	previous := l.stage
	l.stage = dispatchInvalid
	return previous == stage && l.rows != nil && req == l.permit.pin.original &&
		l.bridge.Current(l.permit.pin)
}

func (l *dispatchLease) finish(next dispatchStage, err error) error {
	if err != nil || !l.bridge.Current(l.permit.pin) {
		return c.Unavailable
	}
	l.stage = next
	return nil
}

func (l *dispatchLease) Authorize(p receiverPermit) error {
	if !l.enter(dispatchAuthorize, p.pin.original) || p != l.permit || p.once == "" {
		return c.Unavailable
	}
	return l.finish(dispatchVerify, l.rows.Authorize(p.once))
}

func (l *dispatchLease) VerifyOrigin(req a.Request) error {
	if !l.enter(dispatchVerify, req) {
		return c.Unavailable
	}
	return l.finish(dispatchLookup, l.rows.VerifyOrigin(req))
}

func (l *dispatchLease) Lookup(req a.Request) (orderedResult, error) {
	if !l.enter(dispatchLookup, req) {
		return orderedResult{}, c.Unavailable
	}
	r, err := l.rows.Lookup(req)
	if err != nil || r.Original != req {
		return orderedResult{}, c.Unavailable
	}
	out := orderedResult{request: req, receipt: r.Receipt}
	next := dispatchDone
	switch r.State {
	case "absent":
		if r.Receipt != (a.Receipt{}) {
			return orderedResult{}, c.Unavailable
		}
		out.status = orderedAbsent
		next = dispatchLock
	case "committed":
		out.status = orderedCommitted
	case "stopped":
		out.status = orderedStopped
	default:
		return orderedResult{}, c.Unavailable
	}
	if next == dispatchDone {
		if !validOrderedResult(req, out) {
			return orderedResult{}, c.Unavailable
		}
		l.expected = out
	}
	if l.finish(next, nil) != nil {
		return orderedResult{}, c.Unavailable
	}
	return out, nil
}

func (l *dispatchLease) LockOrdered(req a.Request) (orderedSnapshot, error) {
	if !l.enter(dispatchLock, req) {
		return orderedSnapshot{}, c.Unavailable
	}
	e, err := l.rows.Lock(req)
	if err != nil {
		return orderedSnapshot{}, c.Unavailable
	}
	x, err := e.snapshot(req)
	next := dispatchPrepare
	if x.remote == remoteUnordered {
		next = dispatchStop
	}
	if l.finish(next, err) != nil {
		return orderedSnapshot{}, c.Unavailable
	}
	l.current = x.current
	return x, nil
}

func (l *dispatchLease) StopLocked(req a.Request, current a.Scope) error {
	if !l.enter(dispatchStop, req) || current != l.current {
		return c.Unavailable
	}
	l.expected = orderedResult{status: orderedStopped, request: req}
	return l.finish(dispatchDone, l.rows.StopLocked(req, current))
}

func (l *dispatchLease) Prepare(rotation Rotation) error {
	if !l.enter(dispatchPrepare, rotation.Request) {
		return c.Unavailable
	}
	return l.finish(dispatchFence, l.rows.Prepare(rotation))
}

func (l *dispatchLease) Fence(tomb s.Tomb) error {
	if !l.enter(dispatchFence, l.permit.pin.original) {
		return c.Unavailable
	}
	return l.finish(dispatchApply, l.rows.Fence(tomb))
}

func (l *dispatchLease) Apply(plan Plan) error {
	req := l.permit.pin.original
	if !l.enter(dispatchApply, plan.Rotation.Request) {
		return c.Unavailable
	}
	out := orderedResult{status: orderedCommitted, request: req, receipt: plan.Receipt}
	if !validOrderedResult(req, out) {
		return c.Unavailable
	}
	l.expected = out
	return l.finish(dispatchDone, l.rows.Apply(plan))
}

// Dispatch attempts the single authorized issuance once. Cancellation, lost
// responses and uncertain commits require read-only recovery by the host.
// Never dispatch again or fall back to another write path.
func (q DispatchSQL) Dispatch(ctx context.Context) (RecoveryRecord, error) {
	if ctx == nil || q.DB == nil || q.Current == nil || q.Consume == nil || q.Open == nil {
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
	b := &dispatchBridge{ctx: ctx, q: q, pin: p}
	result := dispatchOrdered(b)
	out := RecoveryRecord{Original: p.original}
	switch result.outcome {
	case receiverCommitted:
		out.State = "committed"
		out.Receipt = result.receipt
	case receiverTerminal:
		out.State = "stopped"
	default:
		return RecoveryRecord{}, c.Unavailable
	}
	if !b.Current(p) {
		return RecoveryRecord{}, c.Unavailable
	}
	return out, nil
}
