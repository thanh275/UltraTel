package contacts

import (
	"context"
	"database/sql"
	"errors"
	"math"
	"strings"

	c "ultratel.local/chat/internal/chatcore"
	p "ultratel.local/chat/internal/profile"
)

// JoinHost operates exclusively in the caller's transaction.
type JoinHost interface {
	// LockJoin locks the pair, owner book and directory until transaction end.
	// Return the authenticated current registration and consent match, a fresh
	// row ID and a stable event ID without creating rows or staging events.
	LockJoin(ctx context.Context, tx *sql.Tx, pair Pair) (book Book, directory p.Directory, current Match, freshRow, eventID string, err error)
	// PersistJoin conditionally checks the current registration and enabled
	// consent version, then atomically writes the edge, direct row, directory,
	// unique seen marker and outbox event. Never dispatch or commit here.
	PersistJoin(ctx context.Context, tx *sql.Tx, match Match, change JoinChange) error
}

func subscriptionJoinError(ctx context.Context, err error) error {
	switch {
	case ctx.Err() != nil:
		return c.Unavailable
	case err == nil:
		return nil
	case errors.Is(err, c.Denied):
		return c.Denied
	case errors.Is(err, c.Stale):
		return c.Stale
	case errors.Is(err, c.Invalid):
		return c.Invalid
	default:
		return c.Unavailable
	}
}

// CommitSubscriptionJoin stages a trusted registration join. The caller owns
// transaction completion and must roll back on any error.
func CommitSubscriptionJoin(ctx context.Context, tx *sql.Tx, source SubscriptionRows, store JoinHost, match Match) error {
	if ctx == nil || ctx.Err() != nil || tx == nil || source.DirectoryHost == nil || store == nil {
		return c.Unavailable
	}
	pair := match.Pair
	if !pair.Owner.Valid() || !pair.Target.Valid() || pair.Owner == pair.Target || pair.Owner.Generation > math.MaxInt64 || match.ConsentVersion == 0 || match.ConsentVersion > math.MaxInt64 || match.NormalizedNumber == "" || strings.TrimSpace(match.NormalizedNumber) != match.NormalizedNumber {
		return c.Invalid
	}
	if ctx.Err() != nil {
		return c.Unavailable
	}
	book, directory, current, freshRow, eventID, err := store.LockJoin(ctx, tx, pair)
	if err = subscriptionJoinError(ctx, err); err != nil {
		return err
	}
	if current.Pair != pair {
		return c.Stale
	}
	v := book.Consent
	if current != match || v.Owner != pair.Owner || !v.Asked || !v.Enabled || v.AfterRestart || v.Version != match.ConsentVersion || !directory.Live(pair.Owner) || !directory.Live(pair.Target) || directory.People[pair.Target].Phone != match.NormalizedNumber {
		return c.Denied
	}
	if ctx.Err() != nil {
		return c.Unavailable
	}
	sub, err := source.ConfirmMatch(ctx, tx, match)
	if err = subscriptionJoinError(ctx, err); err != nil {
		return err
	}
	change, err := PlanJoined(book, directory, sub, match, freshRow, eventID)
	if err = subscriptionJoinError(ctx, err); err != nil {
		return err
	}
	j := change.Joining
	if j.Pair != pair {
		return c.Stale
	}
	if !j.Notify {
		return nil
	}
	event := change.Event
	if event == nil || event.To != pair.Owner || event.From != pair.Target || event.Kind != "joined" || event.ID == "" || event.ID != eventID {
		return c.Invalid
	}
	if j.Row == "" || j.CreateRow && j.Row != freshRow || !j.CreateRow && j.Row != book.Rows[pair] || change.Book.Rows[pair] != j.Row || !change.Book.Seen[pair] {
		return c.Stale
	}
	if ctx.Err() != nil {
		return c.Unavailable
	}
	err = store.PersistJoin(ctx, tx, match, change)
	return subscriptionJoinError(ctx, err)
}
