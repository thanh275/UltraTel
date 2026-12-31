package m3flow

import (
	"context"

	a "ultratel.local/chat/internal/access"
	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/restart"
)

// EntryRestart is provisioned only by the authenticated trusted host.
// Key is the immutable server-verified request key. Supply exactly one
// capability, with Dispatch supplied only after the durable dispatched CAS.
// ReceiptRef resolves only an authenticated immutable durable receipt reference.
type EntryRestart struct {
	Pin        restart.RecoveryPin
	Key        string
	Current    func(context.Context, restart.RecoveryPin) bool
	Fresh      *restart.FreshLookup
	Recovery   *restart.RecoveryLookup
	Dispatch   *restart.DispatchSQL
	ReceiptRef func(context.Context, restart.RecoveryRecord) (string, error)
}

func (e EntryRestart) Run(ctx context.Context, op, key string, generation int64) (map[string]any, error) {
	const maxSafe = 9007199254740991
	p := e.Pin
	req := p.Original
	if (op != "restart" && op != "restartAccount") || key == "" || key != e.Key ||
		req.Operation != key || !req.Scope.Valid() || generation < 1 || generation > maxSafe ||
		req.Scope.Generation != uint64(generation) || p.Installation == "" || p.Issued == "" ||
		p.Binding == "" || p.Authority == "" {
		return nil, c.Denied
	}
	if ctx == nil || e.Current == nil || e.ReceiptRef == nil {
		return nil, c.Unavailable
	}
	if _, ok := ctx.Deadline(); !ok || ctx.Err() != nil {
		return nil, c.Unavailable
	}

	var run func(context.Context) (restart.RecoveryRecord, error)
	switch {
	case e.Fresh != nil && e.Recovery == nil && e.Dispatch == nil:
		q := *e.Fresh
		if op != "restart" || q.Read.Pin != p {
			return nil, c.Denied
		}
		run = q.Inspect
	case e.Recovery != nil && e.Fresh == nil && e.Dispatch == nil:
		q := *e.Recovery
		if q.Pin != p {
			return nil, c.Denied
		}
		run = q.Reconcile
	case e.Dispatch != nil && e.Fresh == nil && e.Recovery == nil:
		q := *e.Dispatch
		if op != "restartAccount" || q.Pin != p || generation == maxSafe {
			return nil, c.Denied
		}
		run = q.Dispatch
	default:
		return nil, c.Unavailable
	}

	current := func() bool {
		return ctx.Err() == nil && e.Current(ctx, p) && ctx.Err() == nil
	}
	if !current() {
		return nil, c.Unavailable
	}
	r, err := run(ctx)
	if !current() || err != nil || r.Original != req {
		return nil, c.Unavailable
	}

	var fields map[string]any
	switch r.State {
	case "eligible", "lock_unknown", "stopped", "absent":
		if op != "restart" || r.Receipt != (a.Receipt{}) {
			return nil, c.Denied
		}
		fields = map[string]any{"state": r.State}
	case "committed":
		receipt := r.Receipt
		if receipt.Original != req || receipt.NewAccount == "" || receipt.NewAccount == req.Scope.Account ||
			receipt.NewGeneration != req.Scope.Generation+1 || receipt.NewGeneration > maxSafe ||
			receipt.CutoverSeq == 0 || receipt.CutoverSeq > maxSafe {
			return nil, c.Unavailable
		}
		if !current() {
			return nil, c.Unavailable
		}
		ref, err := e.ReceiptRef(ctx, r)
		if !current() || err != nil || ref == "" {
			return nil, c.Unavailable
		}
		if op == "restart" {
			fields = map[string]any{
				"state": "committed", "receipt_id": ref,
				"generation": int64(receipt.NewGeneration), "cutover_seq": int64(receipt.CutoverSeq),
			}
		} else {
			fields = map[string]any{
				"receipt": ref, "cutoverSeq": int64(receipt.CutoverSeq),
				"generation": int64(receipt.NewGeneration), "account": receipt.NewAccount,
				"operation": req.Operation, "device": req.Scope.Device,
			}
		}
	default:
		return nil, c.Unavailable
	}
	out, err := projectEntry(op, fields)
	if err != nil {
		return nil, c.Denied
	}
	if !current() {
		return nil, c.Unavailable
	}
	return out, nil
}
