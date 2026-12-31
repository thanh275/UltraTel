package m3flow

import (
	"context"
	"database/sql"
	"net/http"

	c "ultratel.local/chat/internal/chatcore"
	p "ultratel.local/chat/internal/profile"
)

// PrivacyRows requires a stable, offline resolver for immutable actor-scoped
// references. Load must lock all relevant generations, names and ACLs through
// commit, including rule members omitted from a pure block change. The trusted
// authority must also guard replays via CheckReplay, which bypass Load.
type PrivacyRows struct {
	Resolve ProfileLookup
	Load    EditPrivacyLoad
	Save    EditPrivacySave
}

func (api M2API) ServePrivacy(w http.ResponseWriter, r *http.Request, rows PrivacyRows) {
	if r == nil || r.URL == nil || r.TLS == nil {
		privateReply(w, r, nil, c.Invalid)
		return
	}
	const path = "/v1/profile/privacy"
	if r.Method != http.MethodPut || r.URL.Path != path {
		privateRouteMiss(w)
		return
	}
	if nilObjectDependency(api.Authority) {
		privateReply(w, r, nil, c.Unavailable)
		return
	}
	t, key, body, err := api.verifyPrivate(r, http.MethodPut, path, true)
	if err != nil {
		privateReply(w, r, nil, err)
		return
	}
	in, err := decodePrivacyInput(body)
	if err != nil {
		privateReply(w, r, nil, err)
		return
	}
	ctx := r.Context()
	if rows.Resolve == nil || rows.Load == nil || rows.Save == nil || ctx.Err() != nil {
		privateReply(w, r, nil, c.Unavailable)
		return
	}
	owner := c.Key{ID: t.Scope.Account, Generation: t.Scope.Generation}
	bindings := make(map[string]c.Key)
	resolve := func(ctx context.Context, ref string) (c.Key, error) {
		if ctx.Err() != nil {
			return c.Key{}, c.Unavailable
		}
		if ref == owner.ID {
			return c.Key{}, c.Denied
		}
		target, err := rows.Resolve(ctx, t, ref)
		if ctx.Err() != nil {
			return c.Key{}, c.Unavailable
		}
		if err != nil {
			return c.Key{}, searchWindowError(err)
		}
		if !target.Valid() || target == owner || ref == target.ID {
			return c.Key{}, c.Denied
		}
		return target, nil
	}
	rule := p.Rule{Audience: in.Audience, Allow: make(map[c.Key]bool), Deny: make(map[c.Key]bool)}
	for i, refs := range [][]string{in.Allow, in.Deny} {
		acl := rule.Allow
		if i == 1 {
			acl = rule.Deny
		}
		for _, ref := range refs {
			target, err := resolve(ctx, ref)
			if err != nil {
				privateReply(w, r, nil, err)
				return
			}
			if rule.Allow[target] || rule.Deny[target] {
				privateReply(w, r, nil, c.Invalid)
				return
			}
			bindings[ref] = target
			acl[target] = true
		}
	}
	ruleChange := p.PrivacyChange{Field: in.Field, Rule: rule}
	change := ruleChange
	if in.Blocked != nil {
		peer, ok := bindings[in.Peer]
		if !ok {
			peer, err = resolve(ctx, in.Peer)
			if err != nil {
				privateReply(w, r, nil, err)
				return
			}
			bindings[in.Peer] = peer
		}
		change = p.PrivacyChange{Peer: peer, Blocked: in.Blocked}
	}
	load := func(ctx context.Context, tx *sql.Tx, actor c.Actor, requested p.PrivacyChange) (p.Directory, error) {
		if ctx.Err() != nil {
			return p.Directory{}, c.Unavailable
		}
		if actor.Ticket != t || actor.Authorize() != nil {
			return p.Directory{}, c.Denied
		}
		directory, err := rows.Load(ctx, tx, actor, requested)
		if ctx.Err() != nil {
			return p.Directory{}, c.Unavailable
		}
		if err != nil {
			return p.Directory{}, err
		}
		if actor.Ticket != t || actor.Authorize() != nil || !directory.Live(owner) {
			return p.Directory{}, c.Denied
		}
		for ref, expected := range bindings {
			current, err := resolve(ctx, ref)
			if err != nil {
				return p.Directory{}, err
			}
			if current != expected || !directory.Live(expected) {
				return p.Directory{}, c.Denied
			}
		}
		if in.Blocked != nil {
			if _, err := p.PrivacyBinding(t, in.Revision, ruleChange); err != nil {
				return p.Directory{}, err
			}
			if !in.matchesRule(directory.People[owner], rule) {
				return p.Directory{}, c.Stale
			}
		}
		if ctx.Err() != nil {
			return p.Directory{}, c.Unavailable
		}
		return directory, nil
	}
	receipt, err := api.editPrivacyReceipt(ctx, t, key, in.Revision, change, load, rows.Save, body)
	if err != nil {
		privateReply(w, r, nil, err)
		return
	}
	out, err := privateReceipt(receipt)
	privateReply(w, r, out, err)
}
