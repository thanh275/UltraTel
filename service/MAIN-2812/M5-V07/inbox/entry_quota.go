package inbox

import (
	"context"
	"database/sql"
	"sync/atomic"

	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/m3flow"
	"ultratel.local/chat/internal/quota"
	"ultratel.local/chat/internal/restart"
)

func bindRestartQuota(e m3flow.EntryRestart, primary *sql.DB, environment, key string) (*m3flow.EntryRestart, error) {
	if e.Dispatch == nil || e.Fresh != nil || e.Recovery != nil || primary == nil || !token.MatchString(environment) {
		return nil, c.Unavailable
	}
	q := *e.Dispatch
	pin := e.Pin
	if key == "" || e.Key != key || pin.Original.Operation != key || q.Pin != pin ||
		!pin.Original.Scope.Valid() || pin.Original.Scope.Generation >= 9007199254740991 ||
		pin.Installation == "" || pin.Issued == "" || pin.Binding == "" || pin.Authority == "" {
		return nil, c.Denied
	}
	open := q.Open
	if open == nil || q.DB == nil || q.DB != primary {
		return nil, c.Unavailable
	}
	q.Open = func(ctx context.Context, tx *sql.Tx, p restart.RecoveryPin) (restart.DispatchRows, error) {
		if missingReceiver(ctx) || ctx.Err() != nil || tx == nil || p != pin {
			return nil, c.Unavailable
		}
		rows, err := open(ctx, tx, p)
		if err != nil || missingReceiver(rows) || ctx.Err() != nil {
			return nil, c.Unavailable
		}
		return &restartQuotaRows{
			DispatchRows: rows,
			pin:          pin,
			ledger:       quota.Ledger{Ctx: ctx, Tx: tx, Environment: environment},
		}, nil
	}
	e.Dispatch = &q
	return &e, nil
}

type restartQuotaRows struct {
	restart.DispatchRows
	pin    restart.RecoveryPin
	ledger quota.Ledger
	used   uint32
}

func (r *restartQuotaRows) Apply(plan restart.Plan) error {
	if r == nil || !atomic.CompareAndSwapUint32(&r.used, 0, 1) {
		return c.Unavailable
	}
	l := r.ledger
	if missingReceiver(r.DispatchRows) || missingReceiver(l.Ctx) || l.Ctx.Err() != nil || l.Tx == nil || !token.MatchString(l.Environment) {
		return c.Unavailable
	}
	req := r.pin.Original
	old := req.Scope
	receipt := plan.Receipt
	if !old.Valid() || old.Generation >= 9007199254740991 ||
		plan.Old != (c.Key{ID: old.Account, Generation: old.Generation}) ||
		receipt.Original != req || plan.Rotation.Request != req ||
		receipt.NewAccount == "" || receipt.NewAccount == old.Account || receipt.NewGeneration != old.Generation+1 ||
		receipt.CutoverSeq == 0 || receipt.CutoverSeq > 9007199254740991 ||
		plan.Rotation.New.Account != receipt.NewAccount || plan.Rotation.New.Generation != receipt.NewGeneration ||
		plan.Registry.Owner.ID != receipt.NewAccount || plan.Registry.Owner.Generation != receipt.NewGeneration {
		return c.Stale
	}
	k := c.Key{ID: receipt.NewAccount, Generation: receipt.NewGeneration}
	var environment string
	if l.Tx.QueryRowContext(l.Ctx, `SELECT environment FROM d1.control WHERE singleton AND environment=$1`, l.Environment).Scan(&environment) != nil || environment != l.Environment || l.Ctx.Err() != nil {
		return c.Unavailable
	}
	if err := r.DispatchRows.Apply(plan); err != nil {
		return err
	}
	if l.Ctx.Err() != nil {
		return c.Unavailable
	}
	return l.Create(k)
}
