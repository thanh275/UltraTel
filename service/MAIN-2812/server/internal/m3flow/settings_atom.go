package m3flow

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"strings"
	"unicode/utf8"

	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
	p "ultratel.local/chat/internal/profile"
)

// SettingsLoad locks the canonical current actor and directory through commit
// in the supplied transaction and verifies that any wallpaper reference belongs
// to the actor and is allowed before saving.
type SettingsLoad func(context.Context, *sql.Tx, c.Actor, p.Settings) (p.Directory, error)

// SettingsSave uses only the supplied transaction and returns true iff the
// expected-revision CAS succeeds.
type SettingsSave func(context.Context, *sql.Tx, c.Actor, uint64, p.Settings) (bool, error)

func (api M2API) EditSettings(ctx context.Context, t devices.Ticket, key string, version uint64, value p.Settings, load SettingsLoad, save SettingsSave) (c.Receipt, error) {
	if nilObjectDependency(ctx) || ctx.Err() != nil || api.DB == nil ||
		nilObjectDependency(api.Authority) || load == nil || save == nil {
		return c.Receipt{}, c.Unavailable
	}
	if !t.Scope.Valid() || t.Session == "" || t.Epoch == 0 {
		return c.Receipt{}, c.Denied
	}
	if key == "" || len(key) > 512 || strings.IndexByte(key, 0) >= 0 ||
		!utf8.ValidString(key) || !utf8.ValidString(t.Scope.Account) ||
		!utf8.ValidString(t.Scope.Device) || !utf8.ValidString(t.Session) ||
		!utf8.ValidString(value.Theme) || !utf8.ValidString(value.Locale) ||
		!utf8.ValidString(value.Wallpaper) || value.Revision != version {
		return c.Receipt{}, c.Invalid
	}
	next, err := c.Next(version)
	if err != nil {
		return c.Receipt{}, searchWindowError(err)
	}
	binding, err := json.Marshal(struct {
		Ticket   devices.Ticket
		Version  uint64
		Settings p.Settings
	}{t, version, value})
	if err != nil {
		return c.Receipt{}, c.Unavailable
	}
	digest := sha256.Sum256(binding)
	actor := c.Key{ID: t.Scope.Account, Generation: t.Scope.Generation}
	cmd := c.Command{
		Actor: actor, ID: key, Kind: "saveSettings", Resource: actor.ID,
		ContentBinding: hex.EncodeToString(digest[:]),
	}
	store := c.SQLAtom{
		DB: api.DB, Ctx: ctx, Access: api.Authority,
		Bind: func(tx *sql.Tx, row c.Transaction) c.Transaction {
			return profileCommitTx{row, tx}
		},
	}
	result, err := c.CommitOnce(store, t, cmd, func(row c.Transaction, a c.Actor) (c.Receipt, []c.Change, error) {
		bound, ok := row.(profileCommitTx)
		if !ok || bound.tx == nil || ctx.Err() != nil {
			return c.Receipt{}, nil, c.Unavailable
		}
		directory, err := load(ctx, bound.tx, a, value)
		if ctx.Err() != nil {
			return c.Receipt{}, nil, c.Unavailable
		}
		if err != nil {
			return c.Receipt{}, nil, searchWindowError(err)
		}
		updated, err := directory.SaveSettings(a, version, value)
		if err != nil {
			return c.Receipt{}, nil, searchWindowError(err)
		}
		if updated.Revision != next {
			return c.Receipt{}, nil, c.Stale
		}
		eventID, err := c.NewEventID()
		if err != nil || ctx.Err() != nil {
			return c.Receipt{}, nil, c.Unavailable
		}
		saved, err := save(ctx, bound.tx, a, version, updated)
		if ctx.Err() != nil {
			return c.Receipt{}, nil, c.Unavailable
		}
		if err != nil {
			return c.Receipt{}, nil, searchWindowError(err)
		}
		if !saved {
			return c.Receipt{}, nil, c.Stale
		}
		return c.Receipt{EventID: eventID, Subject: actor.ID, Revision: next}, []c.Change{{
			Kind: "settings.changed", Subject: actor.ID, Scope: "self", Audience: actor, Revision: next,
		}}, nil
	})
	if ctx.Err() != nil {
		return c.Receipt{}, c.Unavailable
	}
	if err != nil {
		return c.Receipt{}, searchWindowError(err)
	}
	if result.Subject != actor.ID || result.Revision != next {
		return c.Receipt{}, c.Stale
	}
	return result, nil
}
