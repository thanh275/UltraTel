package m3flow

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"strings"
	"unicode/utf8"

	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
	p "ultratel.local/chat/internal/profile"
)

// EditPrivacyLoad treats the change as immutable and uses only the supplied
// transaction to lock the authoritative directory, generations and ACLs
// through commit.
type EditPrivacyLoad func(context.Context, *sql.Tx, c.Actor, p.PrivacyChange) (p.Directory, error)

// EditPrivacySave returns true only for a successful expected-version CAS
// in the supplied transaction. It atomically invalidates stale projections
// for messaging, calls, invites, profiles and read receipts. It never notifies
// a blocked peer, alters shared groups or deletes history.
type EditPrivacySave func(context.Context, *sql.Tx, c.Actor, uint64, p.Person) (bool, error)

type privacyStore struct {
	api     M2API
	ctx     context.Context
	load    EditPrivacyLoad
	save    EditPrivacySave
	wire    []byte
	receipt *c.Receipt
}

var _ p.PrivacyStore = privacyStore{}

func (api M2API) EditPrivacy(ctx context.Context, t devices.Ticket, key string, version uint64, input p.PrivacyChange, load EditPrivacyLoad, save EditPrivacySave) (uint64, error) {
	receipt, err := api.editPrivacyReceipt(ctx, t, key, version, input, load, save, nil)
	return receipt.Revision, err
}

func (api M2API) editPrivacyReceipt(ctx context.Context, t devices.Ticket, key string, version uint64, input p.PrivacyChange, load EditPrivacyLoad, save EditPrivacySave, wire []byte) (c.Receipt, error) {
	if nilObjectDependency(ctx) || ctx.Err() != nil || nilObjectDependency(api.DB) ||
		nilObjectDependency(api.Authority) || nilObjectDependency(load) || nilObjectDependency(save) {
		return c.Receipt{}, c.Unavailable
	}
	if !t.Scope.Valid() || t.Session == "" || t.Epoch == 0 {
		return c.Receipt{}, c.Denied
	}
	if key == "" || len(key) > 512 || strings.IndexByte(key, 0) >= 0 ||
		!utf8.ValidString(key) || !utf8.ValidString(t.Scope.Account) ||
		!utf8.ValidString(t.Scope.Device) || !utf8.ValidString(t.Session) {
		return c.Receipt{}, c.Invalid
	}
	if wire != nil && (len(wire) == 0 || len(wire) > 1048576) {
		return c.Receipt{}, c.Invalid
	}
	var receipt c.Receipt
	store := privacyStore{api: api, ctx: ctx, load: load, save: save, wire: wire, receipt: &receipt}
	revision, err := p.CommitPrivacy(store, t, key, version, input)
	if ctx.Err() != nil {
		return c.Receipt{}, c.Unavailable
	}
	if err != nil {
		return c.Receipt{}, searchWindowError(err)
	}
	if receipt.Revision != revision || receipt.EventID == "" {
		return c.Receipt{}, c.Stale
	}
	return receipt, nil
}

func (s privacyStore) OncePrivacy(t devices.Ticket, operation string, version uint64, input p.PrivacyChange, apply func(c.Actor, p.Directory) (p.Person, error)) (uint64, error) {
	if apply == nil || s.receipt == nil || s.ctx.Err() != nil {
		return 0, c.Unavailable
	}
	next, err := c.Next(version)
	if err != nil {
		return 0, err
	}
	binding, err := p.PrivacyBinding(t, version, input)
	if err != nil {
		return 0, searchWindowError(err)
	}
	if s.wire != nil {
		h := sha256.New()
		h.Write([]byte("setPrivacy.http.v1\x00" + binding + "\x00"))
		h.Write(s.wire)
		binding = hex.EncodeToString(h.Sum(nil))
	}
	actor := c.Key{ID: t.Scope.Account, Generation: t.Scope.Generation}
	cmd := c.Command{
		Actor: actor, ID: operation, Kind: "setPrivacy", Resource: actor.ID,
		ContentBinding: binding,
	}
	store := c.SQLAtom{
		DB: s.api.DB, Ctx: s.ctx, Access: s.api.Authority,
		Bind: func(tx *sql.Tx, row c.Transaction) c.Transaction {
			return profileCommitTx{row, tx}
		},
	}
	result, err := c.CommitOnce(store, t, cmd, func(row c.Transaction, a c.Actor) (c.Receipt, []c.Change, error) {
		bound, ok := row.(profileCommitTx)
		if !ok || bound.tx == nil || s.ctx.Err() != nil {
			return c.Receipt{}, nil, c.Unavailable
		}
		directory, err := s.load(s.ctx, bound.tx, a, input)
		if s.ctx.Err() != nil {
			return c.Receipt{}, nil, c.Unavailable
		}
		if err != nil {
			return c.Receipt{}, nil, searchWindowError(err)
		}
		person, err := apply(a, directory)
		if s.ctx.Err() != nil {
			return c.Receipt{}, nil, c.Unavailable
		}
		if err != nil {
			return c.Receipt{}, nil, searchWindowError(err)
		}
		if person.Key != actor || person.Version != next {
			return c.Receipt{}, nil, c.Stale
		}
		eventID, err := c.NewEventID()
		if err != nil || s.ctx.Err() != nil {
			return c.Receipt{}, nil, c.Unavailable
		}
		saved, err := s.save(s.ctx, bound.tx, a, version, person)
		if s.ctx.Err() != nil {
			return c.Receipt{}, nil, c.Unavailable
		}
		if err != nil {
			return c.Receipt{}, nil, searchWindowError(err)
		}
		if !saved {
			return c.Receipt{}, nil, c.Stale
		}
		return c.Receipt{EventID: eventID, Subject: actor.ID, Revision: next}, []c.Change{{
			Kind: "privacy.changed", Subject: actor.ID, Scope: "self", Audience: actor, Revision: next,
		}}, nil
	})
	if s.ctx.Err() != nil {
		return 0, c.Unavailable
	}
	if err != nil {
		return 0, searchWindowError(err)
	}
	if result.Command != cmd || result.Subject != actor.ID || result.Revision != next || result.EventID == "" {
		return 0, c.Stale
	}
	*s.receipt = result
	return result.Revision, nil
}
