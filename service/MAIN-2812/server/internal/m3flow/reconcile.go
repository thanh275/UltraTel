package m3flow

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"strings"
	"time"
	"unicode/utf8"

	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
)

// ReconcileSend looks up a committed send for a trusted authenticated session.
func (api M2API) ReconcileSend(ctx context.Context, t devices.Ticket, key string, body []byte) (map[string]any, error) {
	if api.DB == nil || api.Authority == nil || ctx == nil || ctx.Err() != nil {
		return nil, c.Unavailable
	}
	if !t.Scope.Valid() || t.Epoch == 0 || t.Session == "" {
		return nil, c.Denied
	}
	if len(body) == 0 || len(body) > 1<<20 || key == "" || len(key) > 512 || !utf8.ValidString(key) || strings.IndexByte(key, 0) >= 0 {
		return nil, c.Invalid
	}
	fields, err := parseFields(body)
	if err != nil {
		return nil, c.Invalid
	}
	input, _, canonical, err := fields.decode("sendMessage", "sendMessage", key)
	if err != nil {
		return nil, c.Invalid
	}
	sum := sha256.Sum256(canonical)
	cmd := c.Command{
		Actor:          c.Key{ID: t.Scope.Account, Generation: t.Scope.Generation},
		ID:             key,
		Kind:           "sendMessage",
		Resource:       input.Room,
		ContentBinding: hex.EncodeToString(sum[:]),
	}
	atom := c.SQLAtom{
		DB: api.DB, Ctx: ctx, Access: api.Authority,
		Bind: func(_ *sql.Tx, base c.Transaction) c.Transaction { return base },
	}
	var receipt c.Receipt
	err = atom.Within(cmd.Actor, cmd.ID, func(tx c.Transaction) error {
		a, e := tx.Context(t)
		if e != nil || a.Ticket != t || a.Key() != cmd.Actor || a.Authorize() != nil {
			return c.Denied
		}
		prior, found, e := tx.Previous()
		if e != nil {
			return e
		}
		if !found {
			return c.Unavailable
		}
		const maxExact = 9007199254740991
		if prior.Command != cmd || prior.EventID == "" || prior.Subject == "" ||
			prior.Seq == 0 || prior.Seq > maxExact || prior.Revision == 0 || prior.Revision > maxExact ||
			prior.At.IsZero() || prior.At.After(a.At) || prior.At.UTC().Year() < 1 || prior.At.UTC().Year() > 9999 {
			return c.Stale
		}
		receipt = prior
		return nil
	})
	if err != nil {
		switch err {
		case c.Denied, c.Stale, c.Invalid, c.Unavailable:
			return nil, err
		default:
			return nil, c.Unavailable
		}
	}
	if ctx.Err() != nil {
		return nil, c.Unavailable
	}
	return map[string]any{
		"revision":   receipt.Revision,
		"event_id":   receipt.EventID,
		"message_id": receipt.Subject,
		"seq":        receipt.Seq,
		"sent_at":    receipt.At.UTC().Format(time.RFC3339Nano),
	}, nil
}
