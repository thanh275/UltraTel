package identity

import (
	"context"
	"database/sql"
	"sync/atomic"
)

// SQLFlowRows is provisioned once for an authenticated operation. Request
// contains the supervisor's canonical device ID, never a wire device claim.
// Revalidate must lock the installation, reservation and phone/mail directory.
type SQLFlowRows struct {
	Grant   EntryGrant
	Vault   FlowVault
	Request Request
	Owner   Owner
	used    atomic.Bool
	turn    *flowTurn
}

type flowTurn struct {
	tx       *sql.Tx
	grant    EntryGrant
	vault    FlowVault
	original LockedFlow
	version  uint64
}

var _ FlowRows = (*SQLFlowRows)(nil)

func (r *SQLFlowRows) LockFlow(ctx context.Context, tx *sql.Tx, key string) (LockedFlow, error) {
	var zero LockedFlow
	if r == nil || !r.used.CompareAndSwap(false, true) {
		return zero, Unavailable
	}
	g, v, req, o := r.Grant, r.Vault, r.Request, r.Owner
	req.Until = flowUTC(req.Until)
	if (g.Action != "startAuth" && g.Action != "cancelAuth") || v.Environment != g.Environment ||
		req.Device != g.Device || !flowRef.MatchString(req.FlowID) || req.Until.IsZero() ||
		(req.Purpose == Signup) != (o == (Owner{})) {
		return zero, Denied
	}
	if _, err := g.Claim(ctx, tx, key, g.Action); err != nil {
		return zero, err
	}
	if err := g.lockOwner(ctx, tx, o); err != nil {
		return zero, err
	}
	current, n, err := v.Load(ctx, tx, req.FlowID)
	if err != nil {
		return zero, err
	}
	if err := g.Check(ctx, tx); err != nil {
		return zero, err
	}
	at, err := entryNow(ctx, tx)
	if err != nil || !at.Before(g.deadline()) {
		return zero, Unavailable
	}
	switch g.Action {
	case "startAuth":
		if n != 0 || current != (Flow{}) {
			return zero, Stale
		}
		if _, err := Start(at, req, o); err != nil {
			return zero, Denied
		}
	case "cancelAuth":
		// Cancel may outlive the original flow, but never the current proof.
		if n == 0 || current.req != req || current.owner != o || !current.MatchesDevice(g.Device, req.Platform) ||
			current.step == Done || current.step == Cancelled {
			return zero, Stale
		}
		// Only a claimed, already spent QR can have an associated PIN flow.
		if req.Purpose == Link && current.step != PIN {
			return zero, Denied
		}
	}
	locked := LockedFlow{OperationID: key, Action: g.Action, Request: req, Owner: o, Current: current, At: at, Authorized: true, Claimed: true}
	r.turn = &flowTurn{tx, g, v, locked, n}
	return locked, nil
}

func (t *flowTurn) retire(ctx context.Context) error {
	req := t.original.Request
	args := []any{t.grant.Environment, req.FlowID, req.Device, req.Purpose}
	// Keep rows for cross-flow budgets, suppression and replay protection.
	const stop = `UPDATE otp.challenge SET state='retired',tag=NULL
 WHERE environment=$1 AND flow_id=$2 AND device=$3 AND purpose=$4
 AND state IN ('queued','sending','ready')`
	result, err := t.tx.ExecContext(ctx, stop, args...)
	if err != nil {
		return Unavailable
	}
	n, err := result.RowsAffected()
	if err != nil || n < 0 || n > 1 {
		return Unavailable
	}
	const consume = `UPDATE otp.proof p SET consumed_at=clock_timestamp()
 FROM otp.challenge c WHERE c.environment=$1 AND c.flow_id=$2 AND c.device=$3 AND c.purpose=$4
 AND p.environment=c.environment AND p.challenge_id=c.challenge_id AND p.consumed_at IS NULL`
	if _, err = t.tx.ExecContext(ctx, consume, args...); err != nil || ctx.Err() != nil {
		return Unavailable
	}
	var active bool
	if t.tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT FROM otp.challenge WHERE environment=$1
 AND flow_id=$2 AND state IN ('queued','sending','ready'))`, t.grant.Environment, req.FlowID).Scan(&active) != nil ||
		active || ctx.Err() != nil {
		return Unavailable
	}
	return nil
}

func (r *SQLFlowRows) SaveFlow(ctx context.Context, tx *sql.Tx, locked LockedFlow, next Flow) (int64, error) {
	if r == nil || r.turn == nil {
		return 0, Unavailable
	}
	t := r.turn
	r.turn = nil
	if t.tx != tx || locked != t.original || locked.OperationID != t.grant.Operation {
		return 0, Denied
	}
	if err := t.grant.Check(ctx, tx); err != nil {
		return 0, err
	}
	req := locked.Request
	var reply map[string]any
	switch locked.Action {
	case "startAuth":
		expected, err := Start(locked.At, req, locked.Owner)
		if err != nil || expected != next || t.version != 0 {
			return 0, Denied
		}
		reply = map[string]any{"flow_id": req.FlowID, "next": string(next.step), "expires_at": req.Until.UnixMilli()}
	case "cancelAuth":
		expected := locked.Current
		expected.Cancel()
		if expected != next || t.version == 0 {
			return 0, Denied
		}
		if err := t.retire(ctx); err != nil {
			return 0, err
		}
		reply = map[string]any{"state": "cancelled"}
	default:
		return 0, Denied
	}
	if err := t.vault.Save(ctx, tx, req.FlowID, t.version, next); err != nil {
		return 0, err
	}
	if locked.Action == "startAuth" {
		at, err := entryNow(ctx, tx)
		if err != nil || at.Before(locked.At) || !at.Before(req.Until) {
			return 0, Expired
		}
	}
	return t.grant.Finish(ctx, tx, reply, false)
}
