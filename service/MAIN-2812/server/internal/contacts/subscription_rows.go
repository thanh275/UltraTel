package contacts

import (
	"context"
	"database/sql"
	"math"
	"strings"

	c "ultratel.local/chat/internal/chatcore"
	p "ultratel.local/chat/internal/profile"
)

// DirectoryHost supplies the separately trusted, owner-scoped protected index.
type DirectoryHost interface {
	LoadBookForUpdate(context.Context, *sql.Tx, c.Actor) (Book, p.Directory, error)
	OSPermission(context.Context, *sql.Tx, c.Actor) (bool, error)
	MatchNumbers(context.Context, *sql.Tx, c.Actor, []string) (map[string]c.Key, error)
	ExactSelector(context.Context, *sql.Tx, c.Actor, Selector) (c.Key, p.Directory, error)
	CompareWriteBook(context.Context, *sql.Tx, c.Actor, uint64, Book, p.Directory) error
	IndexNumber(context.Context, *sql.Tx, c.Key, string) ([]byte, error)
}

type SubscriptionRows struct {
	DirectoryHost
}

var _ BookHost = SubscriptionRows{}

// SubscriptionRowsDDL is applied offline by the schema owner.
const SubscriptionRowsDDL = `CREATE TABLE IF NOT EXISTS m2.contact_subscriptions (
    owner_id text NOT NULL CHECK (owner_id <> ''),
    generation bigint NOT NULL CHECK (generation > 0),
    number_tag bytea NOT NULL CHECK (octet_length(number_tag) = 32 AND number_tag <> decode(repeat('00', 32), 'hex')),
    consent_version bigint NOT NULL CHECK (consent_version > 0),
    PRIMARY KEY (owner_id, generation, number_tag)
);`

func (r SubscriptionRows) subscriptionTag(ctx context.Context, tx *sql.Tx, owner c.Key, number string) ([32]byte, error) {
	var zero [32]byte
	if ctx.Err() != nil {
		return zero, c.Unavailable
	}
	if number == "" || strings.TrimSpace(number) != number {
		return zero, c.Invalid
	}
	raw, err := r.IndexNumber(ctx, tx, owner, number)
	if err != nil || ctx.Err() != nil || len(raw) != len(zero) {
		return zero, c.Unavailable
	}
	tag := [32]byte(raw)
	if tag == zero {
		return zero, c.Unavailable
	}
	return tag, nil
}

// ReplaceSubscriptions runs under the book lock in the caller's transaction.
func (r SubscriptionRows) ReplaceSubscriptions(ctx context.Context, tx *sql.Tx, a c.Actor, sub Subscription) error {
	if ctx == nil || ctx.Err() != nil || tx == nil || r.DirectoryHost == nil {
		return c.Unavailable
	}
	if a.Authorize() != nil || sub.Owner != a.Key() {
		return c.Denied
	}
	if sub.Owner.Generation > math.MaxInt64 || sub.Version > math.MaxInt64 || len(sub.Numbers) != 0 && sub.Version == 0 {
		return c.Invalid
	}
	seen := make(map[string]bool, len(sub.Numbers))
	tags := make(map[[32]byte]bool, len(sub.Numbers))
	for _, number := range sub.Numbers {
		if seen[number] {
			return c.Invalid
		}
		seen[number] = true
		tag, err := r.subscriptionTag(ctx, tx, sub.Owner, number)
		if err != nil {
			return err
		}
		if tags[tag] {
			return c.Invalid
		}
		tags[tag] = true
	}
	if ctx.Err() != nil {
		return c.Unavailable
	}
	generation := int64(sub.Owner.Generation)
	_, err := tx.ExecContext(ctx, `DELETE FROM m2.contact_subscriptions WHERE owner_id = $1 AND generation = $2`, sub.Owner.ID, generation)
	if err != nil || ctx.Err() != nil {
		return c.Unavailable
	}
	for tag := range tags {
		result, err := tx.ExecContext(ctx, `INSERT INTO m2.contact_subscriptions (owner_id, generation, number_tag, consent_version) VALUES ($1, $2, $3, $4)`, sub.Owner.ID, generation, tag[:], int64(sub.Version))
		if err != nil || result == nil || ctx.Err() != nil {
			return c.Unavailable
		}
		n, err := result.RowsAffected()
		if err != nil || n != 1 || ctx.Err() != nil {
			return c.Unavailable
		}
	}
	return nil
}

// ConfirmMatch locks the exact subscription before PlanJoined evaluates consent.
func (r SubscriptionRows) ConfirmMatch(ctx context.Context, tx *sql.Tx, m Match) (Subscription, error) {
	if ctx == nil || ctx.Err() != nil || tx == nil || r.DirectoryHost == nil {
		return Subscription{}, c.Unavailable
	}
	owner := m.Pair.Owner
	if !owner.Valid() || !m.Pair.Target.Valid() || owner == m.Pair.Target || owner.Generation > math.MaxInt64 || m.ConsentVersion == 0 || m.ConsentVersion > math.MaxInt64 {
		return Subscription{}, c.Invalid
	}
	tag, err := r.subscriptionTag(ctx, tx, owner, m.NormalizedNumber)
	if err != nil {
		return Subscription{}, err
	}
	var found int
	err = tx.QueryRowContext(ctx, `SELECT 1 FROM m2.contact_subscriptions WHERE owner_id = $1 AND generation = $2 AND consent_version = $3 AND number_tag = $4 FOR UPDATE`, owner.ID, int64(owner.Generation), int64(m.ConsentVersion), tag[:]).Scan(&found)
	if ctx.Err() != nil {
		return Subscription{}, c.Unavailable
	}
	if err == sql.ErrNoRows {
		return Subscription{}, c.Denied
	}
	if err != nil || found != 1 {
		return Subscription{}, c.Unavailable
	}
	return Subscription{Owner: owner, Version: m.ConsentVersion, Numbers: []string{m.NormalizedNumber}}, nil
}
