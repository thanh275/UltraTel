package contacts

import (
	"context"
	"database/sql"
	"maps"
	"reflect"
	"regexp"
	"strings"
	"unicode/utf8"

	c "ultratel.local/chat/internal/chatcore"
	p "ultratel.local/chat/internal/profile"
)

// BookUnit retains a mutable People map across selector resolution. Its
// view must not alias the locked privacy rules used to authorize a write.
func copyContactPerson(person p.Person) p.Person {
	person.Blocks = maps.Clone(person.Blocks)
	person.Contacts = maps.Clone(person.Contacts)
	person.Rules = maps.Clone(person.Rules)
	for field, rule := range person.Rules {
		rule.Allow = maps.Clone(rule.Allow)
		rule.Deny = maps.Clone(rule.Deny)
		person.Rules[field] = rule
	}
	return person
}

func copyContactDirectory(d p.Directory) p.Directory {
	d.People = maps.Clone(d.People)
	for k, person := range d.People {
		d.People[k] = copyContactPerson(person)
	}
	d.Names = maps.Clone(d.Names)
	d.Reserved = maps.Clone(d.Reserved)
	return d
}

var contactUsername = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]{4,31}$`)

// person links the protected A1 profile to the exact current D1 account.
// first is reserved for the interval after StageRegistration but before
// EnrollmentWriter projects the first device in that same transaction.
func (r *Repository) person(ctx context.Context, tx *sql.Tx, k c.Key, first bool) (p.Person, error) {
	var zero p.Person
	if !r.live(ctx, tx) {
		return zero, c.Unavailable
	}
	if !validContactKey(k) {
		return zero, c.Denied
	}
	const account = `SELECT a.label,a.username,a.phone_index FROM d1.accounts a
 WHERE a.id=$2 AND a.generation=$3 AND a.status='active'
 AND NOT EXISTS (SELECT FROM authority.retired x WHERE x.environment=$1 AND x.account_id=a.id AND x.generation=a.generation)`
	const current = account + ` AND EXISTS(SELECT FROM authority.principal u WHERE u.environment=$1
 AND u.account_id=a.id AND u.generation=a.generation FOR SHARE) FOR SHARE OF a`
	const fresh = account + ` AND a.version=1 AND a.epoch=1 AND a.devices=1
 AND NOT EXISTS(SELECT FROM authority.principal u WHERE u.environment=$1 AND u.account_id=a.id) FOR SHARE OF a`
	q := current
	if first {
		q = fresh
	}
	var name, user, index string
	err := tx.QueryRowContext(ctx, q, r.auth.Environment, k.ID, k.Generation).Scan(&name, &user, &index)
	if err == sql.ErrNoRows {
		return zero, c.Denied
	}
	if err != nil {
		return zero, c.Unavailable
	}
	person, err := r.auth.People.LockPerson(ctx, tx, k)
	if err != nil || !r.live(ctx, tx) {
		return zero, c.Unavailable
	}
	if !person.Active || person.Key != k || person.Version == 0 || person.Name != name || person.Username != user || name == "" || !contactNumber.MatchString(person.Phone) {
		return zero, c.Stale
	}
	actual, err := r.phone(ctx, tx, person.Phone)
	if err != nil {
		return zero, err
	}
	if actual != index {
		return zero, c.Stale
	}
	return person, nil
}

// A projection rewrite needs every live edge. Read-only delivery and
// preflight lock just the affected pair, avoiding unrelated phone lookups.
func (r *Repository) directory(ctx context.Context, tx *sql.Tx, k, only c.Key) (bookState, p.Directory, error) {
	var zero bookState
	var empty p.Directory
	owner, err := r.person(ctx, tx, k, false)
	if err != nil {
		return zero, empty, err
	}
	state, err := r.loadBook(ctx, tx, k)
	if err != nil {
		return zero, empty, err
	}
	d := p.Directory{People: map[c.Key]p.Person{k: owner}}
	for target := range state.Book.Edges {
		if only.Valid() && target != only {
			continue
		}
		person, err := r.person(ctx, tx, target, false)
		if err == c.Denied {
			continue
		}
		if err != nil {
			return zero, empty, err
		}
		d.People[target] = person
	}
	// Older generations may remain in the encrypted history but never grant
	// a current relationship to a replacement ID.
	for target, on := range owner.Contacts {
		if !on || state.Book.Edges[target].Revision == 0 {
			return zero, empty, c.Stale
		}
	}
	return state, d, nil
}

func (r *Repository) publish(ctx context.Context, tx *sql.Tx, b Book, d p.Directory) error {
	owner := b.Consent.Owner
	if !r.live(ctx, tx) || !d.Live(owner) {
		return c.Unavailable
	}
	projected, err := PublishEdges(d, b)
	if err != nil {
		return err
	}
	want := projected.People[owner]
	current, err := r.person(ctx, tx, owner, false)
	if err != nil {
		return err
	}
	if !maps.Equal(want.Contacts, d.People[owner].Contacts) || want.Version != current.Version {
		return c.Stale
	}
	if maps.Equal(current.Contacts, want.Contacts) {
		return nil
	}
	if err = r.auth.People.PublishContacts(ctx, tx, owner, current.Version, maps.Clone(want.Contacts)); err != nil {
		return c.Unavailable
	}
	after, err := r.person(ctx, tx, owner, false)
	if err != nil {
		return err
	}
	if !maps.Equal(after.Contacts, want.Contacts) {
		return c.Stale
	}
	after.Contacts = current.Contacts
	if !reflect.DeepEqual(after, current) {
		return c.Stale
	}
	return nil
}

// Profile is used after the private route has resolved its opaque profile
// reference. Both the caller and subject remain locked through projection.
func (r *Repository) Profile(ctx context.Context, tx *sql.Tx, a c.Actor, target c.Key) (p.Directory, error) {
	var empty p.Directory
	if err := r.lock(ctx, tx); err != nil {
		return empty, err
	}
	if err := r.actor(ctx, tx, a); err != nil {
		return empty, err
	}
	d := p.Directory{People: make(map[c.Key]p.Person, 2)}
	for _, k := range []c.Key{a.Key(), target} {
		if d.Live(k) {
			continue
		}
		person, err := r.person(ctx, tx, k, false)
		if err != nil {
			return empty, err
		}
		d.People[k] = person
	}
	if d.Blocked(a.Key(), target) {
		return empty, c.Denied
	}
	if err := r.actor(ctx, tx, a); err != nil {
		return empty, err
	}
	return d, nil
}

// Match the indexed value first, then check the exact protected field and
// privacy using ResolveContact. Multiple active owners fail closed.
func (r *Repository) find(ctx context.Context, tx *sql.Tx, s Selector) (c.Key, error) {
	var zero c.Key
	if !r.live(ctx, tx) {
		return zero, c.Unavailable
	}
	if s.Value == "" || len(s.Value) > 512 || !utf8.ValidString(s.Value) || strings.TrimSpace(s.Value) != s.Value || strings.IndexByte(s.Value, 0) >= 0 {
		return zero, c.Invalid
	}
	var q, value string
	switch s.By {
	case "phone":
		index, err := r.phone(ctx, tx, s.Value)
		if err != nil {
			return zero, err
		}
		q = `SELECT id,generation FROM d1.accounts WHERE status='active' AND phone_index=$1 LIMIT 2 FOR SHARE`
		value = index
	case "username":
		if !contactUsername.MatchString(s.Value) {
			return zero, c.Invalid
		}
		q = `SELECT id,generation FROM d1.accounts WHERE status='active' AND lower(username COLLATE "C")=$1 LIMIT 2 FOR SHARE`
		value = strings.ToLower(s.Value)
	case "qr":
		k, err := r.auth.People.QR(ctx, tx, s.Value)
		if err != nil || !validContactKey(k) || !r.live(ctx, tx) {
			return zero, c.Denied
		}
		return k, nil
	default:
		return zero, c.Invalid
	}
	rows, err := tx.QueryContext(ctx, q, value)
	if err != nil {
		return zero, c.Unavailable
	}
	defer rows.Close()
	var k c.Key
	for rows.Next() {
		if k.Valid() || rows.Scan(&k.ID, &k.Generation) != nil || !validContactKey(k) {
			return zero, c.Stale
		}
	}
	if rows.Err() != nil || rows.Close() != nil || !r.live(ctx, tx) {
		return zero, c.Unavailable
	}
	if !k.Valid() {
		return zero, c.Denied
	}
	return k, nil
}
