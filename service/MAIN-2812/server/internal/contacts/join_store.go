package contacts

import (
	"context"
	"database/sql"
	"reflect"

	c "ultratel.local/chat/internal/chatcore"
	p "ultratel.local/chat/internal/profile"
)

// SQLJoinStore binds the legacy CommitJoined API to one authenticated
// registration event. It shares the ledger and queue of RegistrationJoin.
// No retry follows a serialization error or an ambiguous commit.
type SQLJoinStore struct {
	rows  *JoinRows
	ctx   context.Context
	event string
}

var _ JoinStore = SQLJoinStore{}

func (j *JoinRows) ForEvent(ctx context.Context, event string) (SQLJoinStore, error) {
	if j == nil || j.db == nil || j.repo == nil || ctx == nil || ctx.Err() != nil || !j.repo.auth.Current() {
		return SQLJoinStore{}, c.Unavailable
	}
	if !joinEvent.MatchString(event) {
		return SQLJoinStore{}, c.Invalid
	}
	return SQLJoinStore{rows: j, ctx: ctx, event: event}, nil
}

func (s SQLJoinStore) UpdateJoin(pair Pair, apply func(Book, p.Directory, Subscription, Match, string, string) (JoinChange, error)) error {
	j, ctx := s.rows, s.ctx
	if j == nil || j.db == nil || ctx == nil || ctx.Err() != nil || apply == nil || !joinEvent.MatchString(s.event) {
		return c.Unavailable
	}
	if !validContactKey(pair.Owner) || !validContactKey(pair.Target) || pair.Owner == pair.Target {
		return c.Invalid
	}
	tx, err := j.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return c.Unavailable
	}
	defer tx.Rollback()
	m, pending, err := j.Claim(ctx, tx, s.event)
	if err != nil {
		return subscriptionJoinError(ctx, err)
	}
	e, err := j.read(ctx, tx, s.event, Pair{})
	if err != nil {
		return subscriptionJoinError(ctx, err)
	}
	if e.pair() != pair || pending != (e.phase == "pending") || pending != e.claimed {
		return c.Stale
	}
	v, err := j.locked(ctx, tx, e)
	if err != nil {
		return subscriptionJoinError(ctx, err)
	}
	if pending && v.match != m {
		return c.Stale
	}
	want, err := v.plan()
	if err != nil {
		return subscriptionJoinError(ctx, err)
	}
	if want.Joining.Notify != pending {
		return c.Stale
	}
	change, err := apply(copyBook(v.state.Book), v.directory, v.sub, v.match, e.record.Fresh, s.event)
	if err != nil {
		return subscriptionJoinError(ctx, err)
	}
	if !j.repo.live(ctx, tx) {
		return c.Unavailable
	}
	if !reflect.DeepEqual(want, change) {
		return c.Stale
	}
	if !pending {
		return nil
	}
	if err = j.PersistJoin(ctx, tx, m, change); err != nil {
		return subscriptionJoinError(ctx, err)
	}
	if err = j.Finish(ctx, tx, s.event, m); err != nil {
		return subscriptionJoinError(ctx, err)
	}
	if !j.repo.live(ctx, tx) || tx.Commit() != nil {
		return c.Unavailable
	}
	return nil
}
