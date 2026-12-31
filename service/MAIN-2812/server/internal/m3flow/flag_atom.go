package m3flow

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"strings"
	"unicode/utf8"

	n "ultratel.local/chat/internal/alerts"
	c "ultratel.local/chat/internal/chatcore"
	flow "ultratel.local/chat/internal/chatflow"
	"ultratel.local/chat/internal/devices"
	i "ultratel.local/chat/internal/inbox"
	p "ultratel.local/chat/internal/profile"
)

type FlagDomain interface {
	// ResolveFlags locks the canonical actor/room snapshot until commit and
	// supplies the trusted latest visible sequence and a fresh event ID.
	ResolveFlags(c.Actor, string) (p.Directory, c.Room, i.Flags, n.Prefs, uint64, string, error)
	// StoreFlags checks both original revisions by CAS in the same transaction.
	StoreFlags(flags i.Flags, prefs n.Prefs, flagsRevision, prefsRevision uint64) error
}

type OpenFlags func(context.Context, *sql.Tx) (FlagDomain, error)

type flagCommitTx struct {
	c.Transaction
	FlagDomain
}

var _ flow.FlagWriter = flagCommitTx{}

func (api M2API) CommitInboxFlags(ctx context.Context, t devices.Ticket, key, room string, version uint64, action string, open OpenFlags) (c.Receipt, error) {
	if nilObjectDependency(ctx) || ctx.Err() != nil || nilObjectDependency(api.DB) ||
		nilObjectDependency(api.Authority) || nilObjectDependency(open) {
		return c.Receipt{}, c.Unavailable
	}
	if !t.Scope.Valid() || t.Session == "" || t.Epoch == 0 {
		return c.Receipt{}, c.Denied
	}
	if key == "" || len(key) > 512 || !utf8.ValidString(key) || strings.IndexByte(key, 0) >= 0 ||
		room == "" || !utf8.ValidString(room) || strings.IndexByte(room, 0) >= 0 {
		return c.Receipt{}, c.Invalid
	}
	next, err := c.Next(version)
	if err != nil {
		return c.Receipt{}, searchWindowError(err)
	}
	binding, err := json.Marshal(struct {
		Room    string
		Version uint64
		Action  string
	}{room, version, action})
	if err != nil {
		return c.Receipt{}, searchWindowError(err)
	}
	digest := sha256.Sum256(binding)
	cmd := c.Command{
		Actor: c.Key{ID: t.Scope.Account, Generation: t.Scope.Generation},
		ID: key, Kind: "setFlags", Resource: room,
		ContentBinding: hex.EncodeToString(digest[:]),
	}
	store := c.SQLAtom{
		DB: api.DB, Ctx: ctx, Access: api.Authority,
		Bind: func(tx *sql.Tx, row c.Transaction) c.Transaction {
			domain, err := open(ctx, tx)
			if err != nil || nilObjectDependency(domain) {
				return nil
			}
			return flagCommitTx{row, domain}
		},
	}
	result, err := flow.SetFlags(store, t, cmd, version, action)
	if err != nil {
		return c.Receipt{}, searchWindowError(err)
	}
	if ctx.Err() != nil {
		return c.Receipt{}, c.Unavailable
	}
	if result.Subject != room || result.Revision != next {
		return c.Receipt{}, c.Stale
	}
	return result, nil
}
