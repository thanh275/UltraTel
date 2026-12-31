package m3flow

import (
	"context"
	"database/sql"
	"maps"
	"reflect"

	c "ultratel.local/chat/internal/chatcore"
	p "ultratel.local/chat/internal/profile"
)

func accountMembers(set map[c.Key]bool, rule p.Rule) {
	for k := range rule.Allow {
		set[k] = true
	}
	for k := range rule.Deny {
		set[k] = true
	}
}

// SQL and JSON never receive Go maps keyed by structs. Only a canonical
// digest of the intended policy is sealed with its affected generations.
func privacyIntent(v p.Person) []byte {
	type rule struct {
		Audience    string
		Allow, Deny []c.Key
	}
	rules := make(map[p.Field]rule, len(v.Rules))
	for field, r := range v.Rules {
		rules[field] = rule{r.Audience, accountSet(r.Allow), accountSet(r.Deny)}
	}
	return privateHash([]any{v.Key, v.Version, accountSet(v.Blocks), rules})
}

func (s *PrivateAccount) Privacy(ctx context.Context, tx *sql.Tx, a c.Actor, input p.PrivacyChange) (p.Directory, error) {
	if s == nil {
		return p.Directory{}, c.Unavailable
	}
	b := s.run.Load()
	d, locked, err := b.directory(ctx, tx, a, nil)
	if err != nil {
		return p.Directory{}, err
	}
	v := d.People[a.Key()]
	peers := map[c.Key]bool{}
	accountMembers(peers, input.Rule)
	if input.Blocked != nil {
		peers[input.Peer] = true
	}
	// For a pure block command the HTTP rule is deliberately omitted from
	// the domain change. Lock its canonical members before the HTTP wrapper
	// verifies that the supplied unchanged rule still matches the directory.
	all := map[c.Key]bool{}
	for k := range peers {
		all[k] = true
	}
	if input.Blocked != nil {
		for _, r := range v.Rules {
			accountMembers(all, r)
		}
	} else {
		accountMembers(all, v.Rules[input.Field])
	}
	for _, key := range accountSet(all) {
		if !key.Valid() || key == a.Key() {
			return p.Directory{}, c.Invalid
		}
		other, live, e := b.People.Current(ctx, tx, key)
		if e != nil {
			return p.Directory{}, e
		}
		if !live {
			if peers[key] {
				return p.Directory{}, c.Denied
			}
			// A retired generation can be dropped from a rule. Never substitute
			// the new holder of the same phone, username or reused account ID.
			continue
		}
		if other.Key != key || !other.Active {
			return p.Directory{}, c.Stale
		}
		d.People[key] = other
		if input.Blocked != nil {
			peers[key] = true
		}
	}
	var next p.Person
	if input.Blocked != nil {
		next, err = d.Block(a, v.Version, input.Peer, *input.Blocked)
	} else {
		next, err = d.SetRule(a, v.Version, input.Field, input.Rule)
	}
	if err != nil {
		return p.Directory{}, err
	}
	intent := accountIntent{Direct: privacyIntent(next), Peers: accountSet(peers)}
	if err = b.stage(ctx, tx, a, accountEdit{"privacy", locked, next.Version}, intent); err != nil {
		return p.Directory{}, err
	}
	return d, nil
}

func (s *PrivateAccount) SavePrivacy(ctx context.Context, tx *sql.Tx, a c.Actor, version uint64, value p.Person) (bool, error) {
	if s == nil {
		return false, c.Unavailable
	}
	b := s.run.Load()
	d, locked, err := b.directory(ctx, tx, a, nil)
	if err != nil {
		return false, err
	}
	want := d.People[a.Key()]
	if want.Version != version || value.Version != version+1 {
		return false, c.Stale
	}
	want.Version, want.Blocks, want.Rules = value.Version, maps.Clone(value.Blocks), maps.Clone(value.Rules)
	for field, rule := range want.Rules {
		rule.Allow, rule.Deny = maps.Clone(rule.Allow), maps.Clone(rule.Deny)
		want.Rules[field] = rule
	}
	if !reflect.DeepEqual(want, value) {
		return false, c.Denied
	}
	if err = b.approve(ctx, tx, a, accountEdit{"privacy", locked, value.Version}, privacyIntent(want)); err != nil {
		return false, err
	}
	return b.store(ctx, tx, a, locked, want)
}
