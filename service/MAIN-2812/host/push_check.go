package host

import (
	"context"
	"database/sql"
	"strings"
	"unicode/utf8"

	"ultratel.local/chat/internal/alerts"
	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
	"ultratel.local/chat/internal/m3flow"
	inbox "ultratel.local/chat/m5inbox"
)

type wakeCheckSink struct {
	target alerts.Target
	plan   alerts.Plan
}

func (s wakeCheckSink) Handoff(target alerts.Target, plan alerts.Plan) error {
	if target != s.target || plan != s.plan {
		return c.Denied
	}
	return nil
}

// checkWake rechecks a claimed alert for an authenticated ticket. The final
// delivery lease must recheck all rights through handoff.
func checkWake(ctx context.Context, db *sql.DB, env string, t devices.Ticket, id string, revision int64, load m3flow.AlertSnapshot, verify alerts.VerifyHandle) (alerts.Target, error) {
	var zero alerts.Target
	if ctx == nil || ctx.Err() != nil || db == nil || load == nil || verify == nil {
		return zero, c.Unavailable
	}
	lock := inbox.NoticeActor(env)
	if lock == nil || id == "" || strings.TrimSpace(id) != id || !utf8.ValidString(id) || strings.ContainsRune(id, 0) || revision <= 0 ||
		!t.Scope.Valid() || t.Epoch == 0 || t.Session == "" || !utf8.ValidString(t.Scope.Account) || !utf8.ValidString(t.Scope.Device) || !utf8.ValidString(t.Session) {
		return zero, c.Denied
	}
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return zero, c.Unavailable
	}
	defer tx.Rollback()
	fail := func(err error) (alerts.Target, error) {
		if ctx.Err() == nil && (err == c.Denied || err == c.Stale) {
			return zero, err
		}
		return zero, c.Unavailable
	}
	a, err := lock(ctx, tx, t)
	if err != nil || ctx.Err() != nil {
		return fail(err)
	}
	if a.Ticket != t || !a.Registry.Current(t) || !a.Key().Valid() || a.At.IsZero() {
		return zero, c.Denied
	}
	target, directory, prefs, event, err := load(ctx, tx, a, id)
	if err != nil || ctx.Err() != nil {
		return fail(err)
	}
	if target.Ticket != t || target.Revision != uint64(revision) || target.Environment != env || event.ID != id {
		return zero, c.Stale
	}
	rows := alerts.TargetRows{Ctx: ctx, Tx: tx, Environment: env, Verify: verify}
	check := func(actor c.Actor) (alerts.Plan, error) {
		plan, err := rows.PlanDelivery(actor, target, directory, prefs, event)
		if err != nil {
			return alerts.Plan{}, err
		}
		sink := wakeCheckSink{target: target, plan: plan}
		return plan, alerts.DispatchAlert(actor, target, directory, prefs, event, sink)
	}
	plan, err := check(a)
	if err != nil || ctx.Err() != nil {
		return fail(err)
	}
	fresh, err := lock(ctx, tx, t)
	if err != nil || ctx.Err() != nil {
		return fail(err)
	}
	if fresh.Ticket != t || !fresh.Registry.Current(t) || fresh.Key() != a.Key() || fresh.At.Before(a.At) {
		return zero, c.Denied
	}
	confirmed, err := check(fresh)
	if err != nil || ctx.Err() != nil {
		return fail(err)
	}
	if confirmed != plan {
		return zero, c.Stale
	}
	if tx.Commit() != nil || ctx.Err() != nil {
		return zero, c.Unavailable
	}
	return target, nil
}
