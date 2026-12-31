package profile

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sort"
	"unicode/utf8"

	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
)

type privacyEntry struct {
	Key   c.Key
	Value bool
}

func privacyEntries(acl map[c.Key]bool, owner c.Key) ([]privacyEntry, error) {
	if acl == nil {
		return nil, nil
	}
	entries := make([]privacyEntry, 0, len(acl))
	for k, v := range acl {
		if !v || !k.Valid() || !utf8.ValidString(k.ID) || k == owner {
			return nil, c.Invalid
		}
		entries = append(entries, privacyEntry{k, v})
	}
	sort.Slice(entries, func(i, j int) bool {
		a, b := entries[i].Key, entries[j].Key
		if a.ID != b.ID {
			return a.ID < b.ID
		}
		return a.Generation < b.Generation
	})
	return entries, nil
}

// PrivacyBinding binds a private replay record. The store must still authorize
// the ticket and enforce directory policy in its transaction.
func PrivacyBinding(actor devices.Ticket, version uint64, input PrivacyChange) (string, error) {
	if !actor.Scope.Valid() || actor.Session == "" || actor.Epoch == 0 ||
		!utf8.ValidString(actor.Scope.Account) || !utf8.ValidString(actor.Scope.Device) ||
		!utf8.ValidString(actor.Session) || !utf8.ValidString(string(input.Field)) ||
		!utf8.ValidString(input.Peer.ID) || !utf8.ValidString(input.Rule.Audience) {
		return "", c.Invalid
	}
	owner := c.Key{ID: actor.Scope.Account, Generation: actor.Scope.Generation}
	r := input.Rule
	if input.Blocked != nil {
		if !input.Peer.Valid() || input.Peer == owner || input.Field != "" ||
			r.Audience != "" || r.Allow != nil || r.Deny != nil {
			return "", c.Invalid
		}
	} else if input.Peer != (c.Key{}) || !known(input.Field) || !validAudience(r.Audience) {
		return "", c.Invalid
	}
	for k := range r.Allow {
		if _, ok := r.Deny[k]; ok {
			return "", c.Invalid
		}
	}
	allow, err := privacyEntries(r.Allow, owner)
	if err != nil {
		return "", err
	}
	deny, err := privacyEntries(r.Deny, owner)
	if err != nil {
		return "", err
	}
	data, err := json.Marshal(struct {
		Actor    devices.Ticket
		Version  uint64
		Field    Field
		Peer     c.Key
		Blocked  *bool
		Audience string
		Allow    []privacyEntry
		Deny     []privacyEntry
	}{actor, version, input.Field, input.Peer, input.Blocked, r.Audience, allow, deny})
	if err != nil {
		return "", c.Unavailable
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), nil
}
