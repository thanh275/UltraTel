package m3flow

import (
	"encoding/json"
	"maps"
	"regexp"

	c "ultratel.local/chat/internal/chatcore"
	p "ultratel.local/chat/internal/profile"
)

type privacyInput struct {
	Field       p.Field
	Audience    string
	Allow, Deny []string
	Peer        string
	Blocked     *bool
	Revision    uint64
}

var privacyRef = regexp.MustCompile(`^[A-Za-z0-9_-]{1,256}$`)

func (in privacyInput) validRule() bool {
	switch in.Field {
	case p.Phone, p.Username, p.Avatar, p.Bio, p.Online, p.Last, p.Read, p.Message, p.Call, p.Invite:
	default:
		return false
	}
	return in.Revision <= 9007199254740990 && (in.Audience == "everyone" || in.Audience == "contacts" || in.Audience == "nobody")
}

func decodePrivacyInput(body []byte) (privacyInput, error) {
	fields, err := parseFields(body)
	if err != nil {
		return privacyInput{}, c.Invalid
	}
	var in privacyInput
	for name, raw := range fields {
		var dst any
		switch name {
		case "field":
			dst = &in.Field
		case "audience":
			dst = &in.Audience
		case "revision":
			dst = &in.Revision
		case "allow":
			dst = &in.Allow
		case "deny":
			dst = &in.Deny
		case "peer":
			dst = &in.Peer
		case "blocked":
			dst = &in.Blocked
		default:
			return privacyInput{}, c.Invalid
		}
		if json.Unmarshal(raw, dst) != nil {
			return privacyInput{}, c.Invalid
		}
	}
	if fields["field"] == nil || fields["audience"] == nil || fields["revision"] == nil || !in.validRule() {
		return privacyInput{}, c.Invalid
	}
	if (fields["peer"] != nil) != (in.Blocked != nil) || in.Blocked != nil && !privacyRef.MatchString(in.Peer) {
		return privacyInput{}, c.Invalid
	}
	seen := make(map[string]bool, len(in.Allow)+len(in.Deny))
	for _, refs := range [][]string{in.Allow, in.Deny} {
		for _, ref := range refs {
			if !privacyRef.MatchString(ref) || seen[ref] {
				return privacyInput{}, c.Invalid
			}
			seen[ref] = true
		}
	}
	return in, nil
}

func (in privacyInput) matchesRule(stored p.Person, resolved p.Rule) bool {
	if !stored.Key.Valid() || !stored.Active || stored.Version != in.Revision || !in.validRule() ||
		resolved.Audience != in.Audience || len(resolved.Allow) != len(in.Allow) || len(resolved.Deny) != len(in.Deny) {
		return false
	}
	for key, allowed := range resolved.Allow {
		if !allowed || !key.Valid() || key == stored.Key || resolved.Deny[key] {
			return false
		}
	}
	for key, denied := range resolved.Deny {
		if !denied || !key.Valid() || key == stored.Key {
			return false
		}
	}
	current, ok := stored.Rules[in.Field]
	if !ok {
		current.Audience = "everyone"
		if in.Field == p.Invite {
			current.Audience = "contacts"
		}
	}
	return current.Audience == resolved.Audience && maps.Equal(current.Allow, resolved.Allow) && maps.Equal(current.Deny, resolved.Deny)
}
