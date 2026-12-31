package host

import (
	"context"
	"database/sql"

	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
)

func wakeTerminal(state string) bool {
	switch state {
	case "accepted", "invalid", "unknown", "dropped":
		return true
	}
	return false
}

func validWakeRevision(purpose string, revision int64) bool {
	return purpose == "alert" && revision > 0 || purpose == "device" && revision == 0
}

// A sending record after a crash is ambiguous and cannot be replayed.
// Accepted means provider acceptance only.
func claimWake(ctx context.Context, db *sql.DB, env string, t devices.Ticket, id, purpose string) (revision int64, won bool, err error) {
	if ctx == nil || ctx.Err() != nil || db == nil {
		return 0, false, c.Unavailable
	}
	if purpose != "alert" && purpose != "device" {
		return 0, false, c.Invalid
	}
	ticket, event, err := wakeKey(env, t, id)
	if err != nil {
		return 0, false, err
	}
	if purpose == "alert" {
		err = db.QueryRowContext(ctx, `UPDATE m2.push_delivery
			SET state = 'sending', changed_at = clock_timestamp()
			WHERE environment = $1 AND ticket_digest = $2 AND event_digest = $3
				AND purpose = 'alert' AND state = 'pending' AND revision > 0
			RETURNING revision`, env, ticket, event).Scan(&revision)
	} else {
		err = db.QueryRowContext(ctx, `INSERT INTO m2.push_delivery
			(environment, ticket_digest, event_digest, purpose, revision, state)
			VALUES ($1, $2, $3, 'device', 0, 'sending')
			ON CONFLICT DO NOTHING RETURNING revision`, env, ticket, event).Scan(&revision)
	}
	if ctx.Err() != nil {
		return 0, false, c.Unavailable
	}
	if err == nil {
		if !validWakeRevision(purpose, revision) {
			return 0, false, c.Unavailable
		}
		return revision, true, nil
	}
	if err != sql.ErrNoRows {
		return 0, false, c.Unavailable
	}
	var storedPurpose, state string
	err = db.QueryRowContext(ctx, `SELECT purpose, state, revision FROM m2.push_delivery
		WHERE environment = $1 AND ticket_digest = $2 AND event_digest = $3`,
		env, ticket, event).Scan(&storedPurpose, &state, &revision)
	if err != nil || ctx.Err() != nil || storedPurpose != purpose || !validWakeRevision(purpose, revision) ||
		(state != "sending" && !wakeTerminal(state)) {
		return 0, false, c.Unavailable
	}
	return revision, false, nil
}

func finishWake(ctx context.Context, db *sql.DB, env string, t devices.Ticket, id, purpose, outcome string) error {
	if ctx == nil || ctx.Err() != nil || db == nil {
		return c.Unavailable
	}
	if (purpose != "alert" && purpose != "device") || !wakeTerminal(outcome) {
		return c.Invalid
	}
	ticket, event, err := wakeKey(env, t, id)
	if err != nil {
		return err
	}
	result, err := db.ExecContext(ctx, `UPDATE m2.push_delivery
		SET state = $5, changed_at = clock_timestamp()
		WHERE environment = $1 AND ticket_digest = $2 AND event_digest = $3
			AND purpose = $4 AND state = 'sending'
			AND ((purpose = 'alert' AND revision > 0) OR (purpose = 'device' AND revision = 0))`,
		env, ticket, event, purpose, outcome)
	if err != nil {
		return c.Unavailable
	}
	n, err := result.RowsAffected()
	if err != nil || n != 1 || ctx.Err() != nil {
		return c.Unavailable
	}
	return nil
}
