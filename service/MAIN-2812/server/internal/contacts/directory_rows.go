package contacts

import (
	"context"
	"database/sql"
	"maps"
	"reflect"
	"slices"

	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
	p "ultratel.local/chat/internal/profile"
)

// DirectoryRows is created per transaction. BookUnit retains a separate view
// while the locked directory is used to authorize the actual transition.
// Use this as the BookHost so the final subscription check also runs.
type DirectoryRows struct {
	repo                                        *Repository
	tx                                          *sql.Tx
	ticket                                      devices.Ticket
	state                                       bookState
	directory, view                             p.Directory
	grant                                       PermissionSubject
	numbers                                     []string
	owners                                      map[string]c.Key
	selected                                    c.Key
	selector                                    Selector
	checked, loaded, started, written, replaced bool
	next                                        bookState
}

var _ DirectoryHost = (*DirectoryRows)(nil)
var _ BookHost = (*DirectoryRows)(nil)

func (r *Repository) OpenDirectory(ctx context.Context, tx *sql.Tx) (*DirectoryRows, error) {
	if !r.live(ctx, tx) {
		return nil, c.Unavailable
	}
	return &DirectoryRows{repo: r, tx: tx}, nil
}

func (u *DirectoryRows) check(ctx context.Context, tx *sql.Tx, a c.Actor) error {
	if u == nil || u.tx == nil || u.tx != tx || !u.repo.live(ctx, tx) {
		return c.Unavailable
	}
	if u.started || u.loaded && u.ticket != a.Ticket {
		return c.Stale
	}
	return u.repo.actor(ctx, tx, a)
}

func (u *DirectoryRows) LoadBookForUpdate(ctx context.Context, tx *sql.Tx, a c.Actor) (Book, p.Directory, error) {
	if err := u.check(ctx, tx, a); err != nil {
		return Book{}, p.Directory{}, err
	}
	if u.loaded || u.selected.Valid() {
		return Book{}, p.Directory{}, c.Stale
	}
	if err := u.repo.lock(ctx, tx); err != nil {
		return Book{}, p.Directory{}, err
	}
	state, d, err := u.repo.directory(ctx, tx, a.Key(), c.Key{})
	if err != nil {
		return Book{}, p.Directory{}, err
	}
	out, view := copyBook(state.Book), copyContactDirectory(d)
	if err := u.repo.actor(ctx, tx, a); err != nil {
		return Book{}, p.Directory{}, err
	}
	u.ticket, u.state, u.directory, u.view, u.loaded = a.Ticket, state, d, view, true
	return out, view, nil
}

func (u *DirectoryRows) OSPermission(ctx context.Context, tx *sql.Tx, a c.Actor) (bool, error) {
	if err := u.check(ctx, tx, a); err != nil {
		return false, err
	}
	if !u.loaded {
		return false, c.Stale
	}
	if u.checked {
		if err := u.confirmGrant(ctx, tx); err != nil {
			return false, err
		}
		return true, nil
	}
	grant, err := u.repo.permission(ctx, tx, permissionTicket(u.ticket))
	if err != nil {
		return false, err
	}
	if !grant.valid() || grant.Owner != a.Key() {
		return false, c.Denied
	}
	u.grant, u.checked = grant, true
	return true, nil
}

// Only the first permission lookup may discover the account epoch and grant.
// Later signed renewals must still belong to that exact continuous grant.
func (u *DirectoryRows) confirmGrant(ctx context.Context, tx *sql.Tx) error {
	expected := permissionTicket(u.ticket)
	expected.IssuedEpoch, expected.Grant = u.grant.IssuedEpoch, u.grant.Grant
	if !u.checked || !expected.valid() || expected != u.grant {
		return c.Denied
	}
	grant, err := u.repo.permission(ctx, tx, expected)
	if err != nil {
		return err
	}
	if grant != expected {
		return c.Denied
	}
	return nil
}

// Verify the original session first. permission then locks the matching
// active account, principal and device, and checks both deadlines against
// clock_timestamp() after the row locks. Repeat after subscription SQL.
func (u *DirectoryRows) confirmWrite(ctx context.Context, tx *sql.Tx, a c.Actor, needsGrant bool) error {
	if u.ticket != a.Ticket || u.tx != tx {
		return c.Stale
	}
	if err := u.repo.actor(ctx, tx, a); err != nil {
		return err
	}
	if needsGrant {
		return u.confirmGrant(ctx, tx)
	}
	return nil
}

func (u *DirectoryRows) resolve(ctx context.Context, tx *sql.Tx, a c.Actor, s Selector) (c.Key, error) {
	k, err := u.repo.find(ctx, tx, s)
	if err != nil {
		return c.Key{}, err
	}
	if k == a.Key() {
		return c.Key{}, c.Denied
	}
	person, err := u.repo.person(ctx, tx, k, false)
	if err != nil {
		return c.Key{}, err
	}
	d := p.Directory{People: map[c.Key]p.Person{a.Key(): u.directory.People[a.Key()], k: person}}
	if _, err = ResolveContact(a, d, k, s); err != nil {
		return c.Key{}, c.Denied
	}
	u.directory.People[k] = person
	return k, nil
}

func (u *DirectoryRows) MatchNumbers(ctx context.Context, tx *sql.Tx, a c.Actor, numbers []string) (map[string]c.Key, error) {
	numbers = slices.Clone(numbers)
	if err := u.check(ctx, tx, a); err != nil {
		return nil, err
	}
	if !u.loaded || u.owners != nil || u.selected.Valid() || !syncEligible(u.state.Book.Consent) || !slices.IsSorted(numbers) {
		return nil, c.Denied
	}
	if _, err := u.OSPermission(ctx, tx, a); err != nil {
		return nil, err
	}
	owners := make(map[string]c.Key)
	for i, n := range numbers {
		if !contactNumber.MatchString(n) || i > 0 && numbers[i-1] == n {
			return nil, c.Invalid
		}
		k, err := u.resolve(ctx, tx, a, Selector{By: "phone", Value: n})
		if err == c.Denied {
			continue
		}
		if err != nil {
			return nil, err
		}
		owners[n] = k
	}
	visible := make(map[c.Key]p.Person, len(owners))
	for _, k := range owners {
		visible[k] = copyContactPerson(u.directory.People[k])
	}
	snapshot := maps.Clone(owners)
	if _, err := u.OSPermission(ctx, tx, a); err != nil {
		return nil, err
	}
	u.numbers, u.owners = numbers, snapshot
	maps.Copy(u.view.People, visible)
	return owners, nil
}

func (u *DirectoryRows) ExactSelector(ctx context.Context, tx *sql.Tx, a c.Actor, s Selector) (c.Key, p.Directory, error) {
	if err := u.check(ctx, tx, a); err != nil {
		return c.Key{}, p.Directory{}, err
	}
	if u.selected.Valid() || u.owners != nil {
		return c.Key{}, p.Directory{}, c.Stale
	}
	if !u.loaded {
		// Standalone resolution needs only the viewer and exact subject. Avoid
		// loading aliases or any unrelated contacts on this read path.
		k, err := u.repo.find(ctx, tx, s)
		if err != nil {
			return c.Key{}, p.Directory{}, err
		}
		d, err := u.repo.Profile(ctx, tx, a, k)
		if err != nil {
			return c.Key{}, p.Directory{}, err
		}
		if _, err = ResolveContact(a, d, k, s); err != nil {
			return c.Key{}, p.Directory{}, c.Denied
		}
		u.selected, u.selector, u.ticket = k, s, a.Ticket
		return k, d, nil
	}
	k, err := u.resolve(ctx, tx, a, s)
	if err != nil {
		return c.Key{}, p.Directory{}, err
	}
	visible := copyContactPerson(u.directory.People[k])
	if err := u.repo.actor(ctx, tx, a); err != nil {
		return c.Key{}, p.Directory{}, err
	}
	u.view.People[k] = visible
	u.selected, u.selector = k, s
	return k, u.view, nil
}

func (u *DirectoryRows) CompareWriteBook(ctx context.Context, tx *sql.Tx, a c.Actor, prior uint64, b Book, d p.Directory) error {
	if err := u.check(ctx, tx, a); err != nil {
		return err
	}
	old := u.state.Book
	if !u.loaded || prior != old.Consent.Version || b.Consent.Owner != a.Key() {
		return c.Stale
	}
	// Recompute the exact permitted transition from the locked original. Never
	// accept a changed seen ledger, row, another owner's alias or hidden target.
	want := copyBook(old)
	next := u.state
	next.Revision++
	var err error
	switch {
	case old.Consent != b.Consent:
		if u.selected.Valid() || u.owners != nil {
			return c.Denied
		}
		// The signed command's explicit-settings decision belongs to
		// SetConsent in chatflow. The store validates only its exact delta.
		version, versionErr := c.Next(prior)
		if versionErr != nil {
			return versionErr
		}
		want.Consent.Version = version
		want.Consent.Asked = true
		want.Consent.Enabled = b.Consent.Enabled
		if b.Consent.Enabled {
			want.Consent.AfterRestart = false
		}
		next.Source, next.LastSync = PermissionSubject{}, 0
		if b.Consent.Enabled {
			if !u.checked {
				return c.Denied
			}
			if _, err = u.OSPermission(ctx, tx, a); err != nil {
				return err
			}
		}
	case u.selected.Valid():
		k := u.selected
		edge, err := AddContact(a, u.directory, k, u.selector, old.Edges[k], old.Edges[k].Revision, b.Edges[k].Alias)
		if err != nil {
			return err
		}
		if want.Edges == nil {
			want.Edges = make(map[c.Key]Edge)
		}
		want.Edges[k] = edge
	default:
		// An empty sync is also a replacement and needs fresh OS permission.
		if err = u.confirmGrant(ctx, tx); err != nil {
			return err
		}
		next.Source, next.LastSync = u.grant, next.Revision
		want, _, err = SyncContacts(a, u.directory, old, prior, u.numbers, u.owners)
		if err != nil {
			return err
		}
	}
	if !reflect.DeepEqual(want, b) {
		return c.Stale
	}
	projected, err := PublishEdges(u.directory, want)
	if err != nil || !reflect.DeepEqual(projected, d) {
		return c.Stale
	}
	// Any error from here requires rollback. Do not authorize another mutation
	// against the old snapshot, even during an external vault callback.
	u.started = true
	next.Book = want
	if err = u.repo.saveBook(ctx, tx, u.state, next); err != nil {
		return err
	}
	if err = u.repo.publish(ctx, tx, want, projected); err != nil {
		return err
	}
	if err = u.confirmWrite(ctx, tx, a, want.Consent.Enabled && !u.selected.Valid()); err != nil {
		return err
	}
	u.written, u.next = true, next
	return nil
}

func (u *DirectoryRows) IndexNumber(ctx context.Context, tx *sql.Tx, k c.Key, n string) ([]byte, error) {
	if u == nil || u.tx == nil || u.tx != tx || !u.repo.live(ctx, tx) {
		return nil, c.Unavailable
	}
	_, requested := slices.BinarySearch(u.numbers, n)
	if !u.loaded || !u.written || !u.checked || u.next.Source != u.grant ||
		u.next.Book.Consent.Owner != k || !requested || u.next.LastSync != u.next.Revision {
		return nil, c.Denied
	}
	return u.repo.tag(ctx, tx, k, n)
}

func (u *DirectoryRows) ReplaceSubscriptions(ctx context.Context, tx *sql.Tx, a c.Actor, sub Subscription) error {
	if u == nil || u.tx != tx || !u.written || u.replaced || u.ticket != a.Ticket {
		return c.Stale
	}
	v := u.next.Book.Consent
	if sub.Owner != v.Owner || sub.Version != v.Version || !slices.Equal(sub.Numbers, u.numbers) {
		return c.Denied
	}
	if len(sub.Numbers) > 0 && (!syncEligible(v) || u.next.LastSync != u.next.Revision) {
		return c.Denied
	}
	if v.Enabled && v == u.state.Book.Consent && u.selected.Valid() {
		return c.Denied
	}
	// Pin the request before any key or SQL callback. Never retry a partial
	// replacement, and let the transaction owner roll back on every error.
	u.replaced = true
	sub.Numbers = slices.Clone(u.numbers)
	if err := u.repo.actor(ctx, tx, a); err != nil {
		return err
	}
	if v.Enabled {
		if v == u.state.Book.Consent && (u.next.Source != u.grant || u.next.LastSync != u.next.Revision) {
			return c.Stale
		}
		if err := u.confirmGrant(ctx, tx); err != nil {
			return err
		}
	}
	if err := (SubscriptionRows{DirectoryHost: u}).ReplaceSubscriptions(ctx, tx, a, sub); err != nil {
		return err
	}
	// A DELETE (including an empty sync) or the final INSERT may have waited
	// past the permission or device expiry. Disabling sync must still be
	// possible after OS revocation, but always requires the original actor.
	return u.confirmWrite(ctx, tx, a, v.Enabled)
}
