package control

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"

	"ultratel.local/chat/internal/devices"
	"ultratel.local/chat/internal/identity"
	"ultratel.local/chat/internal/notify"
)

// Record only the original recipient of this sealed ordinal, inside the
// admission transaction. This is not delivery. A later authorized handoff
// must independently produce both a terminal PIN receipt and a wake receipt
// for this exact ticket. No session or alert payload crosses the SQL boundary.
func bindSecurityPIN(ctx context.Context, tx *sql.Tx, env, delivery string, ordinal int, x notify.Envelope, t devices.Ticket) error {
	s, e := t.Scope, x.Event
	if (e.Kind != "wrong_pin" && e.Kind != "new_device") || !s.Valid() || e.Account != s.Account ||
		e.Generation != s.Generation || s.Device == e.Target || t.Epoch == 0 || t.Session == "" || t.Session != x.Session {
		return identity.Denied
	}
	// The same canonical digest is used by wakeKey and readScopeHash.
	raw, err := json.Marshal(t)
	defer clear(raw)
	if err != nil {
		return identity.Unavailable
	}
	ticket, session := sha256.Sum256(raw), sha256.Sum256([]byte(t.Session))
	var ok bool
	const q = `SELECT authority.bind_security_pin($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`
	if tx.QueryRowContext(ctx, q, env, x.ID, delivery, ordinal, e.Kind, s.Account, s.Generation,
		s.Device, t.Epoch, s.PinEpoch, session[:], ticket[:]).Scan(&ok) != nil || !ok || ctx.Err() != nil {
		return identity.Unavailable
	}
	return nil
}
