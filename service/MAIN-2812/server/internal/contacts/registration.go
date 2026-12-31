package contacts

import (
	c "ultratel.local/chat/internal/chatcore"
	p "ultratel.local/chat/internal/profile"
)

// JoinStore runs apply synchronously exactly once under the pair lock with
// current consent, directory, subscription, authenticated registration match,
// a fresh row ID and a stable event ID. On error it rolls back. Only when
// Joining.Notify is true, it atomically persists the returned book, directory,
// row and seen marker and queues Event. Replay must never recreate a row.
// Queue only. Dispatch must recheck consent before delivery.
type JoinStore interface {
	UpdateJoin(pair Pair, apply func(Book, p.Directory, Subscription, Match, string, string) (JoinChange, error)) error
}

func CommitJoined(store JoinStore, pair Pair) error {
	if !pair.Owner.Valid() || !pair.Target.Valid() || pair.Owner == pair.Target {
		return c.Invalid
	}
	if store == nil {
		return c.Unavailable
	}
	called := false
	var applyErr error
	err := store.UpdateJoin(pair, func(b Book, d p.Directory, sub Subscription, m Match, freshRow, eventID string) (JoinChange, error) {
		if called {
			applyErr = c.Stale
			return JoinChange{}, applyErr
		}
		called = true
		if m.Pair != pair {
			applyErr = c.Stale
			return JoinChange{}, applyErr
		}
		var change JoinChange
		change, applyErr = PlanJoined(b, d, sub, m, freshRow, eventID)
		return change, applyErr
	})
	if err != nil {
		return err
	}
	if !called {
		return c.Unavailable
	}
	return applyErr
}
