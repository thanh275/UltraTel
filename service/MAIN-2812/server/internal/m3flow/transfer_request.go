package m3flow

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
	"ultratel.local/chat/internal/storage"
)

type TransferRequest struct {
	Op, Object, Room, Kind, Reservation, Inventory string
	Part, Parts                                  int
	Bytes, CipherBytes, Offset                    int64
}

const transferMaxSafe = 1<<53 - 1

func transferClean(v string) bool {
	return len(v) >= 1 && len(v) <= 192 && utf8.ValidString(v) && strings.TrimSpace(v) == v && strings.IndexFunc(v, unicode.IsControl) < 0
}

func (r TransferRequest) valid() bool {
	if !transferClean(r.Object) || r.Bytes < 0 || r.Bytes > transferMaxSafe || r.CipherBytes < 0 || r.CipherBytes > transferMaxSafe || r.Offset < 0 || r.Offset > transferMaxSafe-r.Bytes {
		return false
	}
	switch r.Op {
	case "beginObject":
		switch r.Kind {
		case "image", "video", "voice", "file":
		default:
			return false
		}
		return transferClean(r.Room) && transferClean(r.Reservation) && r.Bytes >= 1 && r.Bytes <= storage.MaxFile && r.CipherBytes > r.Bytes && r.Parts >= 1 && r.Parts <= 10000 && r.Part == 0 && r.Offset == 0 && r.Inventory == ""
	case "signPart":
		return r.Part >= 1 && r.Part <= 10000 && r.Bytes > 0 && r.Room == "" && r.Kind == "" && r.Reservation == "" && r.Inventory == "" && r.Parts == 0 && r.CipherBytes == 0
	case "finishObject":
		return transferClean(r.Inventory) && r.Room == "" && r.Kind == "" && r.Reservation == "" && r.Part == 0 && r.Parts == 0 && r.Bytes == 0 && r.CipherBytes == 0 && r.Offset == 0
	}
	return false
}

func (r TransferRequest) Command(t devices.Ticket, key string) (c.Command, error) {
	if !transferClean(t.Scope.Account) || !transferClean(t.Scope.Device) || t.Scope.Generation == 0 || t.Scope.PinEpoch == 0 || !transferClean(t.Session) || t.Epoch == 0 || !transferClean(key) || !r.valid() {
		return c.Command{}, c.Invalid
	}
	data, err := json.Marshal(r)
	if err != nil {
		return c.Command{}, c.Invalid
	}
	sum := sha256.Sum256(data)
	return c.Command{
		Actor:          c.Key{ID: t.Scope.Account, Generation: t.Scope.Generation},
		ID:             key,
		Kind:           r.Op,
		Resource:       r.Object,
		ContentBinding: hex.EncodeToString(sum[:]),
	}, nil
}

func (r TransferRequest) matches(a c.Actor, x UploadState) bool {
	st := x.Media
	o, h := st.Object, st.Hold
	if !r.valid() || !a.Key().Valid() || a.At.IsZero() || st.Balance.Owner != a.Key() || h.Owner != a.Key() || h.ID == "" || st.Balance.Holds[h.ID] != h || !h.Until.After(a.At) || h.ID != o.Hold || h.Object != o.ID || h.Kind != o.Kind || h.Bytes != o.Plain {
		return false
	}
	if o.ID != r.Object || o.Owner != a.Key() || o.Room == "" || o.Room != st.Room.ID || o.Zone == "" || o.Zone != st.Zone || o.Upload == "" || o.Version != "" || o.Ready || o.Fenced || o.Deleted || !o.Expires.After(a.At) || o.Expires.After(h.Until) {
		return false
	}
	switch r.Op {
	case "beginObject":
		return r.Room == o.Room && r.Kind == o.Kind && r.Reservation == h.ID && r.Bytes == o.Plain && r.CipherBytes == o.Cipher && r.Parts == o.Parts
	case "signPart":
		return r.Part == x.Part && r.Part <= o.Parts && r.Offset == x.Offset && r.Bytes == x.Bytes && r.Offset+r.Bytes <= o.Cipher && x.TTL > 0 && x.TTL <= 5*time.Minute
	case "finishObject":
		// The trusted store must resolve r.Inventory to x.Evidence before matching.
		b := x.Evidence
		return b.Integrity && b.Immutable && b.Version != "" && b.Zone == o.Zone && b.Object == o.ID && b.Upload == o.Upload && b.Cipher == o.Cipher && len(b.Parts) == o.Parts
	}
	return false
}
