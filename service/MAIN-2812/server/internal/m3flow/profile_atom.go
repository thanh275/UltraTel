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

// EditProfileLoad uses only the supplied transaction to lock the authoritative
// directory, username claims and avatar access through commit.
type EditProfileLoad func(context.Context, *sql.Tx, c.Actor, p.Patch) (p.Directory, p.AvatarAccess, error)

// EditProfileSave uses only the supplied transaction and returns true iff the
// expected-version CAS succeeds. It atomically saves Person, checks username
// uniqueness and reservation expiry, merges Names preserving unrelated
// reservations, releases only the old profile avatar reference without deleting
// shared objects, and invalidates affected caches.
type EditProfileSave func(context.Context, *sql.Tx, c.Actor, uint64, p.Update) (bool, error)

type profileCommitTx struct {
	c.Transaction
	tx *sql.Tx
}

type profileStore struct {
	api     M2API
	ctx     context.Context
	load    EditProfileLoad
	save    EditProfileSave
	receipt *c.Receipt
}

var _ p.ProfileStore = profileStore{}

func (api M2API) EditProfile(ctx context.Context, t devices.Ticket, key string, version uint64, patch p.Patch, load EditProfileLoad, save EditProfileSave) (uint64, error) {
	return api.commitProfile(ctx, t, key, version, patch, load, save, nil)
}

func (api M2API) patchProfile(ctx context.Context, t devices.Ticket, key string, version uint64, patch p.Patch, load EditProfileLoad, save EditProfileSave) (c.Receipt, error) {
	if version >= 9007199254740991 {
		return c.Receipt{}, c.Invalid
	}
	var receipt c.Receipt
	revision, err := api.commitProfile(ctx, t, key, version, patch, load, save, &receipt)
	if err != nil {
		return c.Receipt{}, err
	}
	if ctx.Err() != nil {
		return c.Receipt{}, c.Unavailable
	}
	if receipt.EventID == "" || receipt.Subject != t.Scope.Account || receipt.Revision != version+1 || receipt.Revision != revision {
		return c.Receipt{}, c.Stale
	}
	return receipt, nil
}

func (api M2API) commitProfile(ctx context.Context, t devices.Ticket, key string, version uint64, patch p.Patch, load EditProfileLoad, save EditProfileSave, receipt *c.Receipt) (uint64, error) {
	if nilObjectDependency(ctx) || ctx.Err() != nil || nilObjectDependency(api.DB) ||
		nilObjectDependency(api.Authority) || nilObjectDependency(load) || nilObjectDependency(save) {
		return 0, c.Unavailable
	}
	if !t.Scope.Valid() || t.Session == "" || t.Epoch == 0 {
		return 0, c.Denied
	}
	if patch.ClearBio && (receipt == nil || patch.Bio != "") {
		return 0, c.Invalid
	}
	if key == "" || len(key) > 512 || strings.IndexByte(key, 0) >= 0 ||
		!utf8.ValidString(key) || !utf8.ValidString(t.Scope.Account) ||
		!utf8.ValidString(t.Scope.Device) || !utf8.ValidString(t.Session) ||
		!utf8.ValidString(patch.Name) || !utf8.ValidString(patch.Username) ||
		!utf8.ValidString(patch.Avatar) || !utf8.ValidString(patch.Bio) {
		return 0, c.Invalid
	}
	revision, err := p.CommitProfile(profileStore{api: api, ctx: ctx, load: load, save: save, receipt: receipt}, t, key, version, patch)
	if ctx.Err() != nil {
		return 0, c.Unavailable
	}
	if err != nil {
		return 0, searchWindowError(err)
	}
	return revision, nil
}

func (s profileStore) OnceProfile(t devices.Ticket, operation string, version uint64, input p.Patch, apply func(c.Actor, p.Directory, p.AvatarAccess) (p.Update, error)) (uint64, error) {
	if apply == nil || s.ctx.Err() != nil {
		return 0, c.Unavailable
	}
	next, err := c.Next(version)
	if err != nil {
		return 0, err
	}
	binding, err := json.Marshal(struct {
		Ticket  devices.Ticket
		Version uint64
		Patch   p.Patch
	}{t, version, input})
	if err != nil {
		return 0, c.Unavailable
	}
	digest := sha256.Sum256(binding)
	actor := c.Key{ID: t.Scope.Account, Generation: t.Scope.Generation}
	cmd := c.Command{
		Actor: actor, ID: operation, Kind: "editProfile", Resource: actor.ID,
		ContentBinding: hex.EncodeToString(digest[:]),
	}
	if s.receipt != nil {
		cmd.Kind = "updateProfile"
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
		directory, access, err := s.load(s.ctx, bound.tx, a, input)
		if s.ctx.Err() != nil {
			return c.Receipt{}, nil, c.Unavailable
		}
		if err != nil {
			return c.Receipt{}, nil, searchWindowError(err)
		}
		update, err := apply(a, directory, access)
		if s.ctx.Err() != nil {
			return c.Receipt{}, nil, c.Unavailable
		}
		if err != nil {
			return c.Receipt{}, nil, searchWindowError(err)
		}
		if update.Person.Key != actor || update.Person.Version != next {
			return c.Receipt{}, nil, c.Stale
		}
		if s.receipt != nil {
			old, ok := directory.People[actor]
			if !ok || a.Key() != actor || old.Key != actor || old.Version != version {
				return c.Receipt{}, nil, c.Stale
			}
			if input.Avatar == "" {
				update.Person.Avatar = old.Avatar
				update.ReleaseAvatar = ""
			}
			if input.Bio == "" && !input.ClearBio {
				update.Person.Bio = old.Bio
			}
		}
		eventID, err := c.NewEventID()
		if err != nil || s.ctx.Err() != nil {
			return c.Receipt{}, nil, c.Unavailable
		}
		saved, err := s.save(s.ctx, bound.tx, a, version, update)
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
			Kind: "profile.changed", Subject: actor.ID, Scope: "self", Audience: actor, Revision: next,
		}}, nil
	})
	if s.ctx.Err() != nil {
		return 0, c.Unavailable
	}
	if err != nil {
		return 0, searchWindowError(err)
	}
	if result.Subject != actor.ID || result.Revision != next {
		return 0, c.Stale
	}
	if s.receipt != nil {
		if result.EventID == "" || result.Command != cmd {
			return 0, c.Stale
		}
		*s.receipt = result
	}
	return result.Revision, nil
}
