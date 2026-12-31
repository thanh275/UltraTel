package groups

import (
	"bytes"
	"encoding/base64"
	"encoding/json"

	"sort"
	"strings"
	"unicode/utf8"

	c "ultratel.local/chat/internal/chatcore"
)

// Maps keyed by generation-qualified principals are represented as sorted
// tuples. A duplicate, malformed or reordered tuple is never authoritative.
type groupTuple[T any] struct {
	Key   c.Key
	Value T
}
type groupRecord struct {
	ID, Profile, Link                     string
	Version, Epoch, LinkEpoch, Last       uint64
	Members                               []groupTuple[Member]
	Banned                                []groupTuple[string]
	Pending                               []groupTuple[Pending]
	Disabled                              map[string]bool
	Approval, History, AdminsOnly, Closed bool
}

func groupKey(k c.Key) bool {
	return k.Valid() && utf8.ValidString(k.ID) && strings.TrimSpace(k.ID) == k.ID && !strings.ContainsRune(k.ID, 0)
}

func tuples[T any](values map[c.Key]T) []groupTuple[T] {
	var out []groupTuple[T]
	for k, v := range values {
		out = append(out, groupTuple[T]{k, v})
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i].Key, out[j].Key
		if a.ID == b.ID {
			return a.Generation < b.Generation
		}
		return a.ID < b.ID
	})
	return out
}

func recordMap[T any](entries []groupTuple[T]) map[c.Key]T {
	out := make(map[c.Key]T, len(entries))
	for _, v := range entries {
		out[v.Key] = v.Value
	}
	return out
}

func validRecord(g Group) bool {
	// Keep the complete uint64 sequence domain of Group and chatcore.Next.
	if g.Version == 0 || g.Epoch == 0 || g.LinkEpoch == 0 || g.Epoch > g.Version || g.LinkEpoch > g.Version ||
		g.Last < g.Version || g.Disabled == nil || g.ID == "" || g.Profile == "" {
		return false
	}
	for _, s := range []string{g.ID} {
		if !utf8.ValidString(s) || strings.ContainsRune(s, 0) || strings.TrimSpace(s) != s {
			return false
		}
	}
	for kind := range g.Disabled {
		if !content(kind) {
			return false
		}
	}
	if g.Closed {
		return g.Members == nil && g.Banned == nil && g.Pending == nil && g.Link == ""
	}
	if !g.valid() || g.Pending == nil || g.Banned == nil {
		return false
	}
	for k := range g.Members {
		if !groupKey(k) {
			return false
		}
	}
	for k, role := range g.Banned {
		if !groupKey(k) || role != c.Member && role != c.Deputy {
			return false
		}
	}
	for k, req := range g.Pending {
		if !groupKey(k) || !groupKey(req.Issuer) || req.Epoch == 0 || req.Epoch > g.LinkEpoch || g.Banned[k] != "" || g.Members[k].Role != "" {
			return false
		}
		switch req.Channel {
		case "link", "qr", "share":
			if req.Direct || k != req.Issuer || req.Epoch != g.LinkEpoch || req.Link != g.Link {
				return false
			}
		case "contact", "username", "phone":
			if !req.Direct || req.Link != "" || req.Issuer == k || g.Members[req.Issuer].Role == "" {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// EncodeRecord is an in-memory codec for the authenticated storage boundary.
// Its output includes invitations and must never be stored or logged directly.
func EncodeRecord(g Group) ([]byte, error) {
	if !validRecord(g) {
		return nil, c.Stale
	}
	x := groupRecord{ID: g.ID, Profile: g.Profile, Link: g.Link, Version: g.Version, Epoch: g.Epoch, LinkEpoch: g.LinkEpoch, Last: g.Last,
		Members: tuples(g.Members), Banned: tuples(g.Banned), Pending: tuples(g.Pending), Disabled: g.Disabled,
		Approval: g.Approval, History: g.History, AdminsOnly: g.AdminsOnly, Closed: g.Closed}
	for i := range x.Members {
		x.Members[i].Value.Until = x.Members[i].Value.Until.UTC()
	}
	// The business layer treats both invitations and profile payloads
	// as opaque strings. Marshal their bytes without JSON Unicode replacement.
	x.Profile = base64.StdEncoding.EncodeToString([]byte(g.Profile))
	x.Link = base64.StdEncoding.EncodeToString([]byte(g.Link))
	for i := range x.Pending {
		x.Pending[i].Value.Link = base64.StdEncoding.EncodeToString([]byte(x.Pending[i].Value.Link))
	}
	raw, err := json.Marshal(x)
	if err != nil || len(raw) > 4<<20 {
		clear(raw)
		return nil, c.Stale
	}
	return raw, nil
}

func DecodeRecord(raw []byte) (Group, error) {
	var x groupRecord
	if len(raw) == 0 || len(raw) > 4<<20 || json.Unmarshal(raw, &x) != nil {
		return Group{}, c.Stale
	}
	decode := func(value *string) bool {
		b, err := base64.StdEncoding.Strict().DecodeString(*value)
		defer clear(b)
		if err != nil {
			return false
		}
		*value = string(b)
		return true
	}
	if !decode(&x.Profile) || !decode(&x.Link) {
		return Group{}, c.Stale
	}
	for i := range x.Pending {
		if !decode(&x.Pending[i].Value.Link) {
			return Group{}, c.Stale
		}
	}
	g := Group{ID: x.ID, Profile: x.Profile, Link: x.Link, Version: x.Version, Epoch: x.Epoch, LinkEpoch: x.LinkEpoch, Last: x.Last,
		Disabled: x.Disabled, Approval: x.Approval, History: x.History, AdminsOnly: x.AdminsOnly, Closed: x.Closed}
	if !g.Closed {
		g.Members = recordMap(x.Members)
		g.Banned = recordMap(x.Banned)
		g.Pending = recordMap(x.Pending)
	}
	canonical, err := EncodeRecord(g)
	defer clear(canonical)
	if err != nil || !bytes.Equal(raw, canonical) {
		return Group{}, c.Stale
	}
	return g, nil
}
