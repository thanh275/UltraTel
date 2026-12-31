package profile

import (
	"maps"
	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
)

type PrivacyChange struct {
	Field   Field
	Rule    Rule
	Peer    c.Key
	Blocked *bool
}

func (change PrivacyChange) clone() PrivacyChange {
	change.Rule.Allow = maps.Clone(change.Rule.Allow)
	change.Rule.Deny = maps.Clone(change.Rule.Deny)
	if change.Blocked != nil {
		blocked := *change.Blocked
		change.Blocked = &blocked
	}
	return change
}

// PrivacyStore runs apply synchronously once on a locked directory and
// registry snapshot with trusted transaction time. Replay must reauthorize
// the actor and return the saved revision without applying again only when
// the operation, actor, version and entire change match exactly.
// Atomically persist the person and replay record and invalidate stale pair
// projections for messaging, calls, invites, profile and read receipts.
// Roll back on any error. Never notify a blocked peer, delete history or
// affect shared groups.
type PrivacyStore interface {
	OncePrivacy(actor devices.Ticket, op string, version uint64, change PrivacyChange, apply func(c.Actor, Directory) (Person, error)) (uint64, error)
}

// CommitPrivacy receives keys and an operation resolved by the trusted adapter.
func CommitPrivacy(store PrivacyStore, actor devices.Ticket, op string, version uint64, change PrivacyChange) (uint64, error) {
	if store == nil {
		return 0, c.Unavailable
	}
	if op == "" || change.Blocked == nil && change.Peer != (c.Key{}) || change.Blocked != nil && !change.Peer.Valid() {
		return 0, c.Invalid
	}
	next, err := c.Next(version)
	if err != nil {
		return 0, err
	}
	change = change.clone()
	var called bool
	var applyErr error
	revision, err := store.OncePrivacy(actor, op, version, change.clone(), func(a c.Actor, d Directory) (Person, error) {
		if called {
			applyErr = c.Stale
			return Person{}, applyErr
		}
		called = true
		if a.Ticket != actor {
			applyErr = c.Denied
			return Person{}, applyErr
		}
		var p Person
		if change.Blocked != nil {
			p, applyErr = d.Block(a, version, change.Peer, *change.Blocked)
		} else {
			p, applyErr = d.SetRule(a, version, change.Field, change.Rule)
		}
		return p, applyErr
	})
	if err != nil {
		return 0, err
	}
	if applyErr != nil {
		return 0, applyErr
	}
	if revision != next {
		return 0, c.Stale
	}
	return revision, nil
}
