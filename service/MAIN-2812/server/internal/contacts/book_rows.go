package contacts

import (
	"context"
	"database/sql"
	"maps"
	"math"

	c "ultratel.local/chat/internal/chatcore"
)

// The owner row is the single serialized contact ledger. LastSync changes
// even when the consent version stays the same. A queued registration cannot
// survive a remove-and-readd of the same number under an older sync.
type bookState struct {
	Book     Book
	Revision uint64
	LastSync uint64
	Source   PermissionSubject
}

func emptyBook(k c.Key, reset bool) Book {
	b := Book{Consent: Consent{Owner: k}, Edges: map[c.Key]Edge{}, Rows: map[Pair]string{}, Seen: map[Pair]bool{}}
	if reset {
		b.Consent = Reset(k)
	}
	return b
}

func copyBook(b Book) Book {
	b.Edges = maps.Clone(b.Edges)
	b.Rows = maps.Clone(b.Rows)
	b.Seen = maps.Clone(b.Seen)
	return b
}

func (s bookState) valid(owner c.Key) bool {
	b := s.Book
	v := b.Consent
	if !validContactKey(owner) || v.Owner != owner || s.Revision == 0 || s.Revision > math.MaxInt64 ||
		v.Version > s.Revision || v.Version != 0 && !v.Asked || v.Enabled && !syncEligible(v) || v.AfterRestart && !v.Asked {
		return false
	}
	if s.LastSync == 0 {
		if s.Source != (PermissionSubject{}) {
			return false
		}
	} else if !syncEligible(v) || s.LastSync > s.Revision || !s.Source.valid() || s.Source.Owner != owner {
		return false
	}
	for k, edge := range b.Edges {
		if !validContactKey(k) || k == owner || edge.Owner != owner || edge.Target != k ||
			edge.Revision == 0 || edge.Revision > s.Revision || edge.Alias != (c.Sealed{}) && !edge.Alias.Bound(owner, k.ID, "alias") {
			return false
		}
	}
	if len(b.Seen) != len(b.Rows) {
		return false
	}
	rows := make(map[string]bool, len(b.Rows))
	for pair, row := range b.Rows {
		if pair.Owner != owner || !b.Seen[pair] || b.Edges[pair.Target].Revision == 0 || !contactID.MatchString(row) || rows[row] {
			return false
		}
		rows[row] = true
	}
	return true
}

func (r *Repository) loadBook(ctx context.Context, tx *sql.Tx, owner c.Key) (bookState, error) {
	var zero, stored bookState
	if !r.live(ctx, tx) || !validContactKey(owner) {
		return zero, c.Unavailable
	}
	const q = `SELECT revision,consent_version,sealed FROM m2.contact_books
 WHERE environment=$1 AND owner_id=$2 AND generation=$3 FOR UPDATE`
	id := rowIdentity{Purpose: "book.v1", Environment: r.auth.Environment, Owner: owner}
	var encrypted []byte
	err := tx.QueryRowContext(ctx, q, id.Environment, owner.ID, owner.Generation).Scan(&id.Revision, &id.Consent, &encrypted)
	if err == sql.ErrNoRows {
		// A legacy owner without a book must opt in explicitly. Never infer
		// consent or a clean restart from a missing row.
		var exists bool
		const subscriptions = `SELECT EXISTS (SELECT FROM m2.contact_subscriptions WHERE owner_id=$1 AND generation=$2)`
		if tx.QueryRowContext(ctx, subscriptions, owner.ID, owner.Generation).Scan(&exists) != nil || exists || !r.live(ctx, tx) {
			return zero, c.Unavailable
		}
		return bookState{Book: emptyBook(owner, true)}, nil
	}
	if err != nil {
		return zero, c.Unavailable
	}
	if err = r.open(ctx, tx, id, encrypted, &stored); err != nil {
		return zero, err
	}
	if !stored.valid(owner) || stored.Revision != id.Revision || stored.Book.Consent.Version != id.Consent {
		return zero, c.Stale
	}
	return stored, nil
}

// A missing book can only be inserted, never upserted. LockPerson holds the
// canonical owner lock even on a first write, and the unique key is the final
// guard against concurrent insertions.
func (r *Repository) saveBook(ctx context.Context, tx *sql.Tx, old, next bookState) error {
	owner := old.Book.Consent.Owner
	if !r.live(ctx, tx) {
		return c.Unavailable
	}
	if old.Revision >= math.MaxInt64 || next.Revision != old.Revision+1 || !next.valid(owner) {
		return c.Stale
	}
	id := rowIdentity{Purpose: "book.v1", Environment: r.auth.Environment, Owner: owner, Revision: next.Revision, Consent: next.Book.Consent.Version}
	encrypted, err := r.seal(ctx, tx, id, next)
	if err != nil {
		return err
	}
	if old.Revision == 0 {
		const insert = `INSERT INTO m2.contact_books(environment,owner_id,generation,revision,consent_version,sealed)
   VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT DO NOTHING`
		err = oneContact(tx.ExecContext(ctx, insert, id.Environment, owner.ID, owner.Generation, id.Revision, id.Consent, encrypted))
	} else {
		const update = `UPDATE m2.contact_books SET revision=$4,consent_version=$5,sealed=$6
   WHERE environment=$1 AND owner_id=$2 AND generation=$3 AND revision=$7 AND consent_version=$8`
		err = oneContact(tx.ExecContext(ctx, update, id.Environment, owner.ID, owner.Generation, id.Revision, id.Consent, encrypted, old.Revision, old.Book.Consent.Version))
	}
	if err != nil {
		return err
	}
	if !r.live(ctx, tx) {
		return c.Unavailable
	}
	return nil
}
