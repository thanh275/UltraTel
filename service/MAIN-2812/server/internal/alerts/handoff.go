package alerts

import (
	"context"
	"database/sql"

	c "ultratel.local/chat/internal/chatcore"
	p "ultratel.local/chat/internal/profile"
)

const AlertHandoffDDL = `CREATE TABLE IF NOT EXISTS m2.alert_handoffs (
	ticket_digest bytea NOT NULL CHECK (octet_length(ticket_digest) = 32),
	event_id text NOT NULL CHECK (event_id <> ''),
	revision bigint NOT NULL CHECK (revision > 0),
	staged_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
	PRIMARY KEY (ticket_digest, event_id)
);`

// StageAlert must enqueue in tx without external delivery. The sender must
// recheck the registry, target, consent, expiry, room access and ring eligibility
// before actual OS delivery.
type StageAlert func(ctx context.Context, tx *sql.Tx, t Target, plan Plan) error

type handoffCheck struct {
	target Target
	plan   Plan
}

func (h handoffCheck) Handoff(t Target, plan Plan) error {
	if t != h.target || plan != h.plan {
		return c.Denied
	}
	return nil
}

// HandoffOnce requires a fresh locked domain snapshot. The caller must roll
// back the transaction on any error. True means staged, never an OS receipt.
func (r TargetRows) HandoffOnce(a c.Actor, expected Target, directory p.Directory, prefs Prefs, event Event, stage StageAlert) (bool, error) {
	if stage == nil {
		return false, c.Unavailable
	}
	plan, err := r.PlanDelivery(a, expected, directory, prefs, event)
	if err != nil {
		return false, err
	}
	if err := DispatchAlert(a, expected, directory, prefs, event, handoffCheck{expected, plan}); err != nil {
		return false, err
	}
	key, err := r.digest(a.Ticket)
	if err != nil {
		return false, err
	}
	result, err := r.Tx.ExecContext(r.Ctx, `INSERT INTO m2.alert_handoffs
		(ticket_digest, event_id, revision) VALUES ($1, $2, $3)
		ON CONFLICT (ticket_digest, event_id) DO NOTHING`, key, plan.EventID, int64(expected.Revision))
	if err != nil {
		return false, c.Unavailable
	}
	n, err := result.RowsAffected()
	if err != nil || r.Ctx.Err() != nil {
		return false, c.Unavailable
	}
	if n == 0 {
		return false, nil
	}
	if n != 1 {
		return false, c.Unavailable
	}
	err = stage(r.Ctx, r.Tx, expected, plan)
	if r.Ctx.Err() != nil {
		return false, c.Unavailable
	}
	if err != nil {
		switch err {
		case c.Denied, c.Invalid, c.Stale, c.Unavailable:
			return false, err
		default:
			return false, c.Unavailable
		}
	}
	return true, nil
}
