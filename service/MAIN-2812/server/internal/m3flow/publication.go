package m3flow

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"unicode"
	"unicode/utf8"

	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
	"ultratel.local/chat/internal/media"
	"ultratel.local/chat/internal/messages"
)

type Publication struct {
	Room, Object, Reservation, Envelope, Source, Album string
	Version                                           uint64
}

func validPublicationID(s string) bool {
	return len(s) > 0 && len(s) <= 192 && utf8.ValidString(s) &&
		strings.TrimSpace(s) == s && strings.IndexFunc(s, unicode.IsControl) == -1
}

func (p Publication) Command(t devices.Ticket, key string) (c.Command, error) {
	if !t.Scope.Valid() || t.Session == "" || t.Epoch == 0 ||
		!validPublicationID(key) || !validPublicationID(p.Room) ||
		!validPublicationID(p.Object) || !validPublicationID(p.Reservation) ||
		!validPublicationID(p.Envelope) || p.Source != "" && !validPublicationID(p.Source) ||
		p.Album != "" && !validPublicationID(p.Album) || p.Version == 0 || p.Version > 1<<53-1 {
		return c.Command{}, c.Invalid
	}
	data, err := json.Marshal(p)
	if err != nil {
		return c.Command{}, err
	}
	sum := sha256.Sum256(data)
	return c.Command{
		Actor:          c.Key{ID: t.Scope.Account, Generation: t.Scope.Generation},
		ID:             key,
		Kind:           "publishAttachment",
		Resource:       p.Room,
		ContentBinding: hex.EncodeToString(sum[:]),
	}, nil
}

func (p Publication) matches(a c.Actor, cmd c.Command, st media.Context, in messages.Input) bool {
	want, err := p.Command(a.Ticket, cmd.ID)
	if err != nil || cmd != want || st.Room.ID != p.Room || st.Room.Version != p.Version ||
		in.RoomVersion != p.Version || in.ClientID != cmd.ID || !st.KeyBound ||
		st.Ref == "" || st.Ref == p.Source || st.Object.ID != p.Object ||
		st.Object.Kind != in.Kind || st.Album != p.Album || in.Body.Ref != p.Envelope {
		return false
	}
	h, ok := st.Balance.Holds[p.Reservation]
	if !ok || h != st.Hold || h.ID != p.Reservation || st.Balance.Owner != a.Key() ||
		h.Owner != a.Key() || h.Object != p.Object || h.Bytes != st.Object.Plain ||
		h.Kind != in.Kind || a.At.IsZero() || !h.Until.After(a.At) {
		return false
	}
	if src := st.Source; src != nil {
		return p.Source != "" && src.Reference.ID == p.Source &&
			src.Reference.Object == p.Object && src.Message.Body.Ref != p.Envelope
	}
	return p.Source == "" && st.Unclaimed && st.Object.Owner == a.Key() &&
		st.Object.Room == p.Room && st.Object.Hold == p.Reservation
}
