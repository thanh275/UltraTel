package m3flow

import (
	"encoding/json"
	"strconv"

	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
)

var objectPaths = map[string]string{
	"/v1/objects/begin":   "beginObject",
	"/v1/objects/part":    "signPart",
	"/v1/objects/finish":  "finishObject",
	"/v1/objects/publish": "publishAttachment",
	"/v1/objects/library": "listMedia",
}

type ObjectInput struct {
	Transfer               TransferRequest
	Publish                Publication
	Room, Category, Cursor string
}

// JSON decoding otherwise replaces unpaired surrogate escapes with U+FFFD.
func objectSurrogatesValid(body []byte) bool {
	for i := 0; i < len(body); i++ {
		if body[i] != '\\' {
			continue
		}
		i++
		if i >= len(body) {
			return false
		}
		if body[i] != 'u' {
			continue
		}
		if i+5 > len(body) {
			return false
		}
		u, err := strconv.ParseUint(string(body[i+1:i+5]), 16, 16)
		if err != nil || u >= 0xdc00 && u <= 0xdfff {
			return false
		}
		i += 4
		if u >= 0xd800 && u <= 0xdbff {
			if i+7 > len(body) || body[i+1] != '\\' || body[i+2] != 'u' {
				return false
			}
			low, err := strconv.ParseUint(string(body[i+3:i+7]), 16, 16)
			if err != nil || low < 0xdc00 || low > 0xdfff {
				return false
			}
			i += 6
		}
	}
	return true
}

func ParseObject(op string, t devices.Ticket, key string, body []byte, find func(reservation string) (string, error)) (ObjectInput, error) {
	if len(body) > 1<<20 || !t.Scope.Valid() || !transferClean(t.Scope.Account) || !transferClean(t.Scope.Device) || !transferClean(t.Session) || t.Epoch == 0 {
		return ObjectInput{}, c.Invalid
	}
	if op == "listMedia" && key != "" || op != "listMedia" && !transferClean(key) {
		return ObjectInput{}, c.Invalid
	}
	fields, err := parseFields(body)
	if err != nil || !objectSurrogatesValid(body) {
		return ObjectInput{}, c.Invalid
	}
	read := func(name string, dst any) bool {
		raw, ok := fields[name]
		if !ok || json.Unmarshal(raw, dst) != nil {
			return false
		}
		delete(fields, name)
		s, isString := dst.(*string)
		return !isString || transferClean(*s)
	}
	optional := func(name string, dst *string) bool {
		return fields[name] == nil || read(name, dst)
	}
	var in ObjectInput
	r := &in.Transfer
	switch op {
	case "beginObject":
		if !read("room", &r.Room) || !read("kind", &r.Kind) || !read("bytes", &r.Bytes) ||
			!read("cipherBytes", &r.CipherBytes) || !read("parts", &r.Parts) ||
			!read("reservation", &r.Reservation) || len(fields) != 0 || find == nil {
			return ObjectInput{}, c.Invalid
		}
		r.Op = op
		// Check the remaining transfer constraints before consulting the store.
		probe := *r
		probe.Object = "pending"
		if !probe.valid() {
			return ObjectInput{}, c.Invalid
		}
		r.Object, err = find(r.Reservation)
		if err != nil {
			return ObjectInput{}, err
		}
	case "signPart":
		if !read("object", &r.Object) || !read("part", &r.Part) || !read("offset", &r.Offset) || !read("bytes", &r.Bytes) || len(fields) != 0 {
			return ObjectInput{}, c.Invalid
		}
		r.Op = op
	case "finishObject":
		if !read("object", &r.Object) || !read("inventory", &r.Inventory) || len(fields) != 0 {
			return ObjectInput{}, c.Invalid
		}
		r.Op = op
	case "publishAttachment":
		p := &in.Publish
		if !read("room", &p.Room) || !read("object", &p.Object) || !read("reservation", &p.Reservation) ||
			!read("version", &p.Version) || !read("envelope", &p.Envelope) ||
			!optional("source", &p.Source) || !optional("album", &p.Album) || len(fields) != 0 {
			return ObjectInput{}, c.Invalid
		}
		if _, err := p.Command(t, key); err != nil {
			return ObjectInput{}, err
		}
		return in, nil
	case "listMedia":
		if !read("room", &in.Room) || !read("category", &in.Category) || !optional("cursor", &in.Cursor) || len(fields) != 0 {
			return ObjectInput{}, c.Invalid
		}
		switch in.Category {
		case "visual", "file", "link", "voice":
			return in, nil
		default:
			return ObjectInput{}, c.Invalid
		}
	default:
		return ObjectInput{}, c.Invalid
	}
	if _, err := r.Command(t, key); err != nil {
		return ObjectInput{}, err
	}
	return in, nil
}
