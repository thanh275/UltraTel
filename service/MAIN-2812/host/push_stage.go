package host

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"unicode"
	"unicode/utf8"

	"ultratel.local/chat/internal/alerts"
	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
)

func wakeKey(env string, t devices.Ticket, id string) ([]byte, []byte, error) {
	if !originEnvironment.MatchString(env) || !t.Scope.Valid() || t.Session == "" || t.Epoch == 0 ||
		!utf8.ValidString(t.Scope.Account) || !utf8.ValidString(t.Scope.Device) || !utf8.ValidString(t.Session) ||
		len(id) == 0 || len(id) > 512 || !utf8.ValidString(id) {
		return nil, nil, c.Invalid
	}
	for _, r := range id {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return nil, nil, c.Invalid
		}
	}
	data, err := json.Marshal(t)
	if err != nil {
		return nil, nil, c.Invalid
	}
	ticket := sha256.Sum256(data)
	event := sha256.Sum256([]byte(id))
	return ticket[:], event[:], nil
}

func stageWake(env string) alerts.StageAlert {
	return func(ctx context.Context, tx *sql.Tx, t alerts.Target, plan alerts.Plan) error {
		if ctx == nil || ctx.Err() != nil || tx == nil {
			return c.Unavailable
		}
		if t.Environment != env || t.Handle == "" || t.Revision == 0 || t.Revision > 9007199254740991 ||
			(plan.Kind != "ring" && plan.Kind != "new_message") {
			return c.Invalid
		}
		switch t.Platform {
		case "IP", "AN", "TA", "PA", "MC", "WN", "WB":
		default:
			return c.Invalid
		}
		ticket, event, err := wakeKey(env, t.Ticket, plan.EventID)
		if err != nil {
			return err
		}
		result, err := tx.ExecContext(ctx, `INSERT INTO m2.push_delivery
			(environment, ticket_digest, event_digest, purpose, revision, state)
			SELECT a.environment, h.ticket_digest, $1, 'alert', h.revision, 'pending'
			FROM m2.alert_handoffs AS h
			JOIN m2.alert_targets AS a ON a.ticket_digest = h.ticket_digest
			WHERE h.ticket_digest = $2 AND h.event_id = $3
				AND h.revision = $4 AND a.revision = $4
				AND a.environment = $5 AND a.handle = $6 AND a.platform = $7`,
			event, ticket, plan.EventID, int64(t.Revision), env, t.Handle, t.Platform)
		if err != nil {
			return c.Unavailable
		}
		n, err := result.RowsAffected()
		if err != nil || n != 1 || ctx.Err() != nil {
			return c.Unavailable
		}
		return nil
	}
}
