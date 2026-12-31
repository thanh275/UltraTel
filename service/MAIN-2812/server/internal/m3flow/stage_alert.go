package m3flow

import (
	"context"
	"database/sql"

	"ultratel.local/chat/internal/access"
	"ultratel.local/chat/internal/alerts"
	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
	p "ultratel.local/chat/internal/profile"
)

// AlertSnapshot must load and lock the canonical recipient target, event,
// room, membership and consent in the supplied transaction until commit.
type AlertSnapshot func(context.Context, *sql.Tx, c.Actor, string) (alerts.Target, p.Directory, alerts.Prefs, alerts.Event, error)

// StageNotification is for private service use after authoritative validation.
// Stage must only enqueue in tx, without network delivery or acknowledgement.
func (api M2API) StageNotification(ctx context.Context, t devices.Ticket, id string, verify alerts.VerifyHandle, load AlertSnapshot, stage alerts.StageAlert) (bool, error) {
	if nilObjectDependency(api.Authority) {
		return false, c.Unavailable
	}
	return api.stageNotification(ctx, t, id, verify, load, stage, api.Authority.LockActor, validSession)
}

// StageWake uses only the private notice loader and preserves the PIN lock.
func (api M2API) StageWake(ctx context.Context, t devices.Ticket, id string, verify alerts.VerifyHandle, load AlertSnapshot, stage alerts.StageAlert, notice LockSession) (bool, error) {
	return api.stageNotification(ctx, t, id, verify, load, stage, notice, validNoticeSession)
}

func validNoticeSession(a c.Actor) bool {
	t := a.Ticket
	return a.Key().Valid() && t.Scope.Valid() && t.Session != "" && t.Epoch > 0 &&
		!a.At.IsZero() && a.Registry.Current(t) && a.Registry.State(t.Scope.Device).Block(a.At) == access.Open
}

func (api M2API) stageNotification(ctx context.Context, t devices.Ticket, id string, verify alerts.VerifyHandle, load AlertSnapshot, stage alerts.StageAlert, lock LockSession, valid func(c.Actor) bool) (bool, error) {
	if api.DB == nil || nilObjectDependency(ctx) || ctx.Err() != nil || nilObjectDependency(api.Authority) ||
		lock == nil || valid == nil || nilObjectDependency(verify) || nilObjectDependency(load) || nilObjectDependency(stage) {
		return false, c.Unavailable
	}
	if id == "" {
		return false, c.Invalid
	}
	env := api.Authority.Environment()
	if env == "" {
		return false, c.Unavailable
	}
	tx, err := api.DB.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return false, c.Unavailable
	}
	defer tx.Rollback()

	sanitize := func(err error) error {
		switch err {
		case c.Denied, c.Invalid, c.Stale:
			return err
		default:
			return c.Unavailable
		}
	}
	a, err := lock(ctx, tx, t)
	if ctx.Err() != nil {
		return false, c.Unavailable
	}
	if err != nil {
		return false, sanitize(err)
	}
	if a.Ticket != t || !valid(a) {
		return false, c.Denied
	}
	target, directory, prefs, event, err := load(ctx, tx, a, id)
	if ctx.Err() != nil {
		return false, c.Unavailable
	}
	if err != nil {
		return false, sanitize(err)
	}
	if target.Ticket != t || target.Environment != env || event.ID != id {
		return false, c.Stale
	}
	rows := alerts.TargetRows{Ctx: ctx, Tx: tx, Environment: env, Verify: verify}
	var accepted alerts.Plan
	calls := 0
	staged, err := rows.HandoffOnce(a, target, directory, prefs, event, func(stageCtx context.Context, stageTx *sql.Tx, got alerts.Target, plan alerts.Plan) error {
		calls++
		if calls != 1 || stageTx != tx || got != target || plan.EventID != id || ctx.Err() != nil {
			return c.Unavailable
		}
		accepted = plan
		return stage(stageCtx, stageTx, got, plan)
	})
	if ctx.Err() != nil {
		return false, c.Unavailable
	}
	if err != nil {
		return false, sanitize(err)
	}
	if !staged && calls == 0 {
		return false, nil
	}
	if !staged || calls != 1 {
		return false, c.Unavailable
	}

	live, err := lock(ctx, tx, t)
	if ctx.Err() != nil {
		return false, c.Unavailable
	}
	if err != nil {
		return false, sanitize(err)
	}
	if live.Ticket != t || !valid(live) || live.Key() != a.Key() || live.At.Before(a.At) {
		return false, c.Denied
	}
	if api.Authority.Environment() != env {
		return false, c.Stale
	}
	plan, err := rows.PlanDelivery(live, target, directory, prefs, event)
	if err != nil {
		return false, sanitize(err)
	}
	if plan != accepted || api.Authority.Environment() != env {
		return false, c.Stale
	}
	if ctx.Err() != nil || tx.Commit() != nil {
		return false, c.Unavailable
	}
	return true, nil
}
