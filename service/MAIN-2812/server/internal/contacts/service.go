package contacts

import (
	"maps"
	"sort"
	"strings"
	c "ultratel.local/chat/internal/chatcore"
	p "ultratel.local/chat/internal/profile"
)

type Consent struct {
	Owner                        c.Key
	Version                      uint64
	Enabled, Asked, AfterRestart bool
}

func Reset(owner c.Key) Consent { return Consent{Owner: owner, Asked: true, AfterRestart: true} }
func SetConsent(a c.Actor, prev Consent, expected uint64, on, explicitSettings bool) (Consent, error) {
	if a.Authorize() != nil || prev.Owner != a.Key() {
		return Consent{}, c.Denied
	}
	if prev.Version != expected {
		return Consent{}, c.Stale
	}
	if on && prev.AfterRestart && !explicitSettings {
		return Consent{}, c.Denied
	}
	v, e := c.Next(expected)
	if e != nil {
		return Consent{}, e
	}
	prev.Version = v
	prev.Enabled = on
	prev.Asked = true
	if on {
		prev.AfterRestart = false
	}
	return prev, nil
}

// The selector is resolved against the current directory, not an old phone edge.
type Selector struct{ By, Value string }

func visible(d p.Directory, viewer, target c.Key, s Selector) bool {
	if viewer == target || d.Blocked(target, viewer) || s.Value == "" {
		return false
	}
	x := d.People[target]
	switch s.By {
	case "phone":
		return x.Phone == s.Value && d.ResolvePolicy(target, viewer, p.Phone)
	case "username":
		return strings.EqualFold(x.Username, s.Value) && d.ResolvePolicy(target, viewer, p.Username)
	case "qr":
		return x.QR == s.Value
	}
	return false
}
func ResolveContact(a c.Actor, d p.Directory, key c.Key, s Selector) (p.Public, error) {
	if a.Authorize() != nil || !visible(d, a.Key(), key, s) {
		return p.Public{}, c.Denied
	}
	return d.Project(a, key)
}

type Edge struct {
	Owner, Target c.Key
	Revision      uint64
	Alias         c.Sealed
}

func AddContact(a c.Actor, d p.Directory, target c.Key, s Selector, old Edge, expected uint64, alias c.Sealed) (Edge, error) {
	if _, e := ResolveContact(a, d, target, s); e != nil {
		return Edge{}, e
	}
	if old.Revision != expected || expected != 0 && (old.Owner != a.Key() || old.Target != target) {
		return Edge{}, c.Stale
	}
	if alias != (c.Sealed{}) && !alias.Bound(a.Key(), target.ID, "alias") {
		return Edge{}, c.Invalid
	}
	v, e := c.Next(expected)
	if e != nil {
		return Edge{}, e
	}
	return Edge{a.Key(), target, v, alias}, nil
}

// Registration consumes only explicitly matched canonical numbers. Pair keys
// include both account generations. Unique join records are NOT reset by clearing chat.
type Pair struct{ Owner, Target c.Key }
type Match struct {
	Pair             Pair
	NormalizedNumber string
	ConsentVersion   uint64
}
type Joining struct {
	Pair              Pair
	Edge              Edge
	Row               string
	CreateRow, Notify bool
}
type Book struct {
	Consent Consent
	Edges   map[c.Key]Edge
	Rows    map[Pair]string
	Seen    map[Pair]bool
}

func (b Book) Joined(d p.Directory, m Match, freshRow string) (Joining, error) {
	k := m.Pair
	v := b.Consent
	if !v.Enabled || v.AfterRestart || v.Owner != k.Owner || v.Version == 0 || m.ConsentVersion != v.Version || !visible(d, k.Owner, k.Target, Selector{"phone", m.NormalizedNumber}) {
		return Joining{}, c.Denied
	}
	if b.Seen[k] {
		return Joining{Pair: k, Row: b.Rows[k]}, nil
	}
	row := b.Rows[k]
	create := row == ""
	if create {
		if freshRow == "" {
			return Joining{}, c.Invalid
		}
		row = freshRow
	}
	edge, ok := b.Edges[k.Target]
	if !ok {
		edge = Edge{Owner: k.Owner, Target: k.Target, Revision: 1}
	} else if edge.Owner != k.Owner || edge.Target != k.Target {
		return Joining{}, c.Stale
	}
	return Joining{k, edge, row, create, true}, nil
}

// Persist edge, direct row, uniqueness and outbox in one transaction snapshot.
func (b *Book) ApplyJoined(d p.Directory, m Match, fresh string) (Joining, error) {
	j, e := b.Joined(d, m, fresh)
	if e != nil || !j.Notify {
		return j, e
	}
	if b.Edges == nil {
		b.Edges = map[c.Key]Edge{}
	}
	if b.Rows == nil {
		b.Rows = map[Pair]string{}
	}
	if b.Seen == nil {
		b.Seen = map[Pair]bool{}
	}
	b.Edges[j.Pair.Target] = j.Edge
	b.Rows[j.Pair] = j.Row
	b.Seen[j.Pair] = true
	return j, nil
}

// Normalize in the permitted address book adapter. The repository resolves
// current owners and replaces its previous subscription set inside this write.
type Subscription struct {
	Owner   c.Key
	Version uint64
	Numbers []string
}

func SyncContacts(a c.Actor, d p.Directory, b Book, version uint64, numbers []string, owners map[string]c.Key) (Book, Subscription, error) {
	v := b.Consent
	if a.Authorize() != nil || !d.Live(a.Key()) || a.Key() != v.Owner || !v.Enabled || !v.Asked || v.AfterRestart || version == 0 || version != v.Version {
		return b, Subscription{}, c.Denied
	}
	unique := map[string]bool{}
	sub := Subscription{Owner: a.Key(), Version: version}
	out := b
	out.Edges = maps.Clone(b.Edges)
	if out.Edges == nil {
		out.Edges = map[c.Key]Edge{}
	}
	for _, number := range numbers {
		if number == "" || strings.TrimSpace(number) != number {
			return b, Subscription{}, c.Invalid
		}
		if unique[number] {
			continue
		}
		unique[number] = true
		sub.Numbers = append(sub.Numbers, number)
		target, ok := owners[number]
		if !ok || !visible(d, a.Key(), target, Selector{"phone", number}) {
			continue
		}
		if old, ok := out.Edges[target]; ok {
			if old.Owner != a.Key() || old.Target != target || old.Revision == 0 {
				return b, Subscription{}, c.Stale
			}
			continue
		}
		out.Edges[target] = Edge{Owner: a.Key(), Target: target, Revision: 1}
	}
	sort.Strings(sub.Numbers)
	return out, sub, nil
}

// Make the one-way edge visible to contact-only policies in the same commit.
func PublishEdges(d p.Directory, b Book) (p.Directory, error) {
	k := b.Consent.Owner
	if !d.Live(k) {
		return d, c.Denied
	}
	owner := d.People[k]
	owner.Contacts = map[c.Key]bool{}
	for key, e := range b.Edges {
		if e.Owner != k || e.Target != key || e.Revision == 0 || key == k {
			return d, c.Stale
		}
		if d.Live(key) {
			owner.Contacts[key] = true
		}
	}
	d.People = maps.Clone(d.People)
	d.People[k] = owner
	return d, nil
}
