package profile

import (
	"strings"

	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
)

// AvatarAccess approves an owner's use of an avatar within the transaction.
type AvatarAccess func(owner c.Key, avatar string) bool

// ProfileStore binds each actor and operation to the exact version and input.
// OnceProfile rechecks current authorization before replaying an identical
// request. For fresh operations it invokes apply synchronously once under lock.
// It enforces username uniqueness and reservation expiry in the transaction,
// atomically committing Person, merging Names while preserving unrelated
// reservations, releasing the old avatar reference and recording the revision.
// ReleaseAvatar removes only the old profile reference. Never delete shared
// objects or create a history gallery. Any error rolls back the transaction.
type ProfileStore interface {
	OnceProfile(actor devices.Ticket, operation string, version uint64, input Patch, apply func(c.Actor, Directory, AvatarAccess) (Update, error)) (uint64, error)
}

func CommitProfile(store ProfileStore, actor devices.Ticket, operation string, version uint64, input Patch) (uint64, error) {
	if store == nil {
		return 0, c.Unavailable
	}
	if operation == "" {
		return 0, c.Invalid
	}
	next, err := c.Next(version)
	if err != nil {
		return 0, err
	}
	calls := 0
	prepared := false
	revision, err := store.OnceProfile(actor, operation, version, input, func(a c.Actor, d Directory, access AvatarAccess) (Update, error) {
		calls++
		if calls != 1 {
			return Update{}, c.Unavailable
		}
		if a.Ticket != actor {
			return Update{}, c.Denied
		}
		update, err := d.UpdateProfile(a, version, input)
		if err != nil {
			return Update{}, err
		}
		old := d.People[a.Key()]
		if old.Username != "" {
			claim, ok := d.Names[strings.ToLower(old.Username)]
			if !ok || claim.Holder != a.Key() || !claim.Until.IsZero() {
				return Update{}, c.Stale
			}
		}
		if input.Avatar != "" && input.Avatar != old.Avatar {
			if access == nil {
				return Update{}, c.Unavailable
			}
			if !access(a.Key(), input.Avatar) {
				return Update{}, c.Denied
			}
		}
		prepared = true
		return update, nil
	})
	if err != nil {
		return 0, err
	}
	if calls > 1 || calls == 1 && !prepared {
		return 0, c.Unavailable
	}
	if revision != next {
		return 0, c.Stale
	}
	return revision, nil
}
