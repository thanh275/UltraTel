package messages

import (
	"bytes"
	"encoding/json"
	"sort"
	"time"
	"unicode/utf8"

	c "ultratel.local/chat/internal/chatcore"
)

type rowPair[T bool | string] struct {
	Key   c.Key
	Value T
}

type messageRow struct {
	ID, ClientID, Room, Kind           string
	Author                             c.Key
	Seq, Version, Policy, ContentSince uint64
	Sent, Edited, Expires              time.Time
	Body                               c.Sealed
	Media                              Reference
	Quote                              Quote
	Attribution                        c.Key
	Removed, Expired, SharedPin        bool
	Hidden, PersonalPins               []rowPair[bool]
	Reactions, Receipts                []rowPair[string]
}

func rowPairs[T bool | string](values map[c.Key]T) []rowPair[T] {
	if values == nil {
		return nil
	}
	pairs := make([]rowPair[T], 0, len(values))
	for k, v := range values {
		pairs = append(pairs, rowPair[T]{Key: k, Value: v})
	}
	sort.Slice(pairs, func(i, j int) bool {
		a, b := pairs[i].Key, pairs[j].Key
		if a.ID != b.ID {
			return a.ID < b.ID
		}
		return a.Generation < b.Generation
	})
	return pairs
}

func rowMap[T bool | string](pairs []rowPair[T]) (map[c.Key]T, error) {
	if pairs == nil {
		return nil, nil
	}
	values := make(map[c.Key]T, len(pairs))
	for _, pair := range pairs {
		if _, exists := values[pair.Key]; exists || !pair.Key.Valid() {
			return nil, c.Invalid
		}
		values[pair.Key] = pair.Value
	}
	return values, nil
}

func validRowMap[T bool | string](values map[c.Key]T) bool {
	for k, v := range values {
		if !k.Valid() || !utf8.ValidString(k.ID) {
			return false
		}
		if s, ok := any(v).(string); ok && !utf8.ValidString(s) {
			return false
		}
	}
	return true
}

func encodeRow(m Message) ([]byte, error) {
	if m.ID == "" || m.Room == "" || m.Seq == 0 || m.Version == 0 || !m.Expired && m.Sent.IsZero() {
		return nil, c.Invalid
	}
	if m.Removed || m.Expired {
		if m.Body != (c.Sealed{}) || m.Media != (Reference{}) || m.Quote != (Quote{}) ||
			m.Author != (c.Key{}) || m.Attribution != (c.Key{}) || m.SharedPin ||
			len(m.Hidden) != 0 || len(m.PersonalPins) != 0 || len(m.Reactions) != 0 || len(m.Receipts) != 0 {
			return nil, c.Invalid
		}
	} else if !m.Author.Valid() {
		return nil, c.Invalid
	}
	if m.Attribution != (c.Key{}) && !m.Attribution.Valid() {
		return nil, c.Invalid
	}
	for _, s := range []string{m.ID, m.ClientID, m.Room, m.Kind, m.Author.ID, m.Attribution.ID,
		m.Media.Object, m.Media.Grant, m.Quote.Source} {
		if !utf8.ValidString(s) {
			return nil, c.Invalid
		}
	}
	for _, h := range []c.Sealed{m.Body, m.Quote.Excerpt} {
		if h != (c.Sealed{}) && !h.Author.Valid() || !utf8.ValidString(h.Author.ID) ||
			!utf8.ValidString(h.Ref) || !utf8.ValidString(h.Purpose) || !utf8.ValidString(h.Room) {
			return nil, c.Invalid
		}
	}
	for _, t := range []time.Time{m.Sent, m.Edited, m.Expires} {
		if _, offset := t.Zone(); offset%60 != 0 {
			return nil, c.Invalid
		}
	}
	if !validRowMap(m.Hidden) || !validRowMap(m.PersonalPins) || !validRowMap(m.Reactions) || !validRowMap(m.Receipts) {
		return nil, c.Invalid
	}
	for _, state := range m.Receipts {
		if state != "delivered" && state != "read" {
			return nil, c.Invalid
		}
	}
	r := messageRow{
		ID: m.ID, ClientID: m.ClientID, Room: m.Room, Kind: m.Kind, Author: m.Author,
		Seq: m.Seq, Version: m.Version, Policy: m.Policy, ContentSince: m.ContentSince,
		Sent: m.Sent, Edited: m.Edited, Expires: m.Expires,
		Body: m.Body, Media: m.Media, Quote: m.Quote, Attribution: m.Attribution,
		Removed: m.Removed, Expired: m.Expired, SharedPin: m.SharedPin,
		Hidden: rowPairs(m.Hidden), PersonalPins: rowPairs(m.PersonalPins),
		Reactions: rowPairs(m.Reactions), Receipts: rowPairs(m.Receipts),
	}
	data, err := json.Marshal(r)
	if err != nil {
		return nil, c.Invalid
	}
	return data, nil
}

func decodeRow(data []byte) (Message, error) {
	var r messageRow
	if !utf8.Valid(data) || json.Unmarshal(data, &r) != nil {
		return Message{}, c.Invalid
	}
	m := Message{
		ID: r.ID, ClientID: r.ClientID, Room: r.Room, Kind: r.Kind, Author: r.Author,
		Seq: r.Seq, Version: r.Version, Policy: r.Policy, ContentSince: r.ContentSince,
		Sent: r.Sent, Edited: r.Edited, Expires: r.Expires,
		Body: r.Body, Media: r.Media, Quote: r.Quote, Attribution: r.Attribution,
		Removed: r.Removed, Expired: r.Expired, SharedPin: r.SharedPin,
	}
	var err error
	if m.Hidden, err = rowMap(r.Hidden); err != nil {
		return Message{}, c.Invalid
	}
	if m.PersonalPins, err = rowMap(r.PersonalPins); err != nil {
		return Message{}, c.Invalid
	}
	if m.Reactions, err = rowMap(r.Reactions); err != nil {
		return Message{}, c.Invalid
	}
	if m.Receipts, err = rowMap(r.Receipts); err != nil {
		return Message{}, c.Invalid
	}
	canonical, err := encodeRow(m)
	if err != nil || !bytes.Equal(data, canonical) {
		return Message{}, c.Invalid
	}
	return m, nil
}
