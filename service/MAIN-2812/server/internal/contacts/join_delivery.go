package contacts

import (
	"context"
	"database/sql"
	"reflect"
	"strings"
	"unicode"
	"unicode/utf8"

	c "ultratel.local/chat/internal/chatcore"
)

// RegistrationJoin consumes trusted in-process registration outbox events.
// All providers must share the same provider scope and use only the supplied
// transaction. Never commit, dispatch externally, log or expose phone numbers.
type RegistrationJoin struct {
	DB        *sql.DB
	Directory DirectoryHost
	Host      JoinHost
	// Claim locks the authoritative event by opaque ID until transaction end.
	// Return true only for a pending authenticated registration match, false
	// only for an already processed event, and an error for any other state.
	Claim func(context.Context, *sql.Tx, string) (Match, bool, error)
	// Finish must revalidate ownership, enabled consent and live target for
	// the exact claimed event and match, then compare-and-set pending to
	// processed in the same transaction. A failed comparison is an error.
	Finish func(context.Context, *sql.Tx, string, Match) error
}

func registrationJoinNil(v any) bool {
	if v == nil {
		return true
	}
	x := reflect.ValueOf(v)
	switch x.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return x.IsNil()
	}
	return false
}

// Deliver returns true only after committing a pending event and its join.
func (r RegistrationJoin) Deliver(ctx context.Context, eventID string) (bool, error) {
	if registrationJoinNil(ctx) || ctx.Err() != nil || r.DB == nil || registrationJoinNil(r.Directory) || registrationJoinNil(r.Host) || r.Claim == nil || r.Finish == nil {
		return false, c.Unavailable
	}
	if eventID == "" || len(eventID) > 512 || !utf8.ValidString(eventID) || strings.IndexByte(eventID, 0) >= 0 || strings.IndexFunc(eventID, unicode.IsSpace) >= 0 {
		return false, c.Invalid
	}
	tx, err := r.DB.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return false, subscriptionJoinError(ctx, err)
	}
	defer tx.Rollback()
	if ctx.Err() != nil {
		return false, c.Unavailable
	}
	m, pending, err := r.Claim(ctx, tx, eventID)
	if err = subscriptionJoinError(ctx, err); err != nil {
		return false, err
	}
	if !pending {
		return false, nil
	}
	err = CommitSubscriptionJoin(ctx, tx, SubscriptionRows{DirectoryHost: r.Directory}, r.Host, m)
	if err = subscriptionJoinError(ctx, err); err != nil {
		return false, err
	}
	err = r.Finish(ctx, tx, eventID, m)
	if err = subscriptionJoinError(ctx, err); err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, c.Unavailable
	}
	return true, nil
}
