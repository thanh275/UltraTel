package m4flow

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"slices"
	"strings"
	"unicode/utf8"

	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
)

type callSchema struct {
	kind, fields, actions string
}

var callSchemas = map[string]callSchema{
	"/v1/calls/grant":          {"issueCallGrant", "call seat", ""},
	"/v1/calls/grant/release":  {"revokeCallGrant", "call seat epoch", ""},
	"/v1/calls/quality":        {"reportMedia", "call seat epoch rtt jitter loss kbps", ""},
	"/v1/calls":                {"startCall", "room mode", ""},
	"/v1/calls/answer":         {"answerCall", "call revision replace?", ""},
	"/v1/calls/decline":        {"declineCall", "call revision", ""},
	"/v1/calls/control":        {"controlCall", "call revision action", "requestVideo acceptVideo rejectVideo audio micOn micOff cameraOn cameraOff"},
	"/v1/calls/end":            {"endCall", "call revision seat", ""},
	"/v1/calls/state":          {"getCall", "call", ""},
	"/v1/calls/link":           {"signalCall", "call seat action", "connected lost reconnect screenLocked"},
	"/v1/calls/history":        {"callHistory", "cursor?", ""},
	"/v1/calls/history/remove": {"deleteCallHistory", "ids all both through", ""},
	"/v1/rooms":                {"openCallRoom", "room mode invite", ""},
	"/v1/rooms/join":           {"joinCallRoom", "call revision replace?", ""},
	"/v1/rooms/invite":         {"inviteCallRoom", "call revision invite", ""},
	"/v1/rooms/leave":          {"leaveCallRoom", "call revision seat", ""},
	"/v1/rooms/manage":         {"manageCallRoom", "call revision action target?", "mute requestMic remove end"},
	"/v1/rooms/mode":           {"changeRoomMode", "call revision mode", ""},
	"/v1/rooms/expand":         {"expandCall", "call revision room invite", ""},
	"/v1/rooms/tracks":         {"roomTracks", "call revision visible", ""},
}

func callIdentifier(s string) bool {
	return validCallText(s) && !strings.ContainsRune(s, utf8.RuneError)
}

func decodeCallFields(body []byte, schema callSchema, fields map[string]any) bool {
	allowed := make(map[string]bool)
	for _, name := range strings.Fields(schema.fields) {
		allowed[strings.TrimSuffix(name, "?")] = !strings.HasSuffix(name, "?")
	}
	d := json.NewDecoder(bytes.NewReader(body))
	if tok, err := d.Token(); err != nil || tok != json.Delim('{') {
		return false
	}
	for d.More() {
		tok, err := d.Token()
		name, ok := tok.(string)
		if err != nil || !ok {
			return false
		}
		if _, ok := allowed[name]; !ok {
			return false
		}
		delete(allowed, name)
		var raw json.RawMessage
		if d.Decode(&raw) != nil || bytes.Equal(raw, []byte("null")) {
			return false
		}
		dst := fields[name]
		if json.Unmarshal(raw, dst) != nil {
			return false
		}
		switch v := dst.(type) {
		case *string:
			if !callIdentifier(*v) {
				return false
			}
		case *uint64:
			if *v == 0 || *v > 1<<53-1 {
				return false
			}
		case *int:
			if raw[0] == '-' || uint64(*v) > 1<<53-1 || name == "loss" && *v > 1000 {
				return false
			}
		case *[]string:
			if len(*v) > 500 || name == "visible" && len(*v) > 10 {
				return false
			}
			seen := make(map[string]bool, len(*v))
			for _, id := range *v {
				if !callIdentifier(id) || seen[id] {
					return false
				}
				seen[id] = true
			}
		case *bool:
		default:
			return false
		}
	}
	if tok, err := d.Token(); err != nil || tok != json.Delim('}') {
		return false
	}
	if _, err := d.Token(); err != io.EOF {
		return false
	}
	for _, required := range allowed {
		if required {
			return false
		}
	}
	return true
}

func ParseCall(path string, t devices.Ticket, key string, body []byte, resolve func(string) (c.Key, error), page func(string) (through, before uint64, err error)) (Input, error) {
	schema, ok := callSchemas[path]
	if !ok || len(body) > 1<<20 || !utf8.Valid(body) {
		return Input{}, c.Invalid
	}
	if !t.Scope.Valid() || !callIdentifier(t.Scope.Account) || !callIdentifier(t.Scope.Device) || !callIdentifier(t.Session) || t.Epoch == 0 {
		return Input{}, c.Denied
	}
	read := schema.kind == "getCall" || schema.kind == "callHistory"
	if read && key != "" || !read && !callIdentifier(key) {
		return Input{}, c.Invalid
	}
	var in Input
	var target, cursor string
	var people []string
	if schema.kind == "callHistory" && len(body) == 0 {
		body = []byte("{}")
	}
	if !decodeCallFields(body, schema, map[string]any{
		"call": &in.Call, "room": &in.Room, "mode": &in.Mode,
		"action": &in.Action, "replace": &in.Replace, "target": &target,
		"revision": &in.Revision, "seat": &in.Seat, "epoch": &in.Epoch,
		"through": &in.Through, "cursor": &cursor, "ids": &in.IDs,
		"all": &in.All, "both": &in.Both, "invite": &people, "visible": &people,
		"rtt": &in.Metrics.RTT, "jitter": &in.Metrics.Jitter,
		"loss": &in.Metrics.LossPermille, "kbps": &in.Metrics.UpKbps,
	}) {
		return Input{}, c.Invalid
	}
	if in.Mode != "" && in.Mode != "audio" && in.Mode != "video" {
		return Input{}, c.Invalid
	}
	if in.Action != "" && !slices.Contains(strings.Fields(schema.actions), in.Action) {
		return Input{}, c.Invalid
	}
	if schema.kind == "manageCallRoom" && (in.Action == "end") != (target == "") {
		return Input{}, c.Invalid
	}
	lookup := func(id string) (c.Key, bool) {
		if resolve == nil {
			return c.Key{}, false
		}
		k, err := resolve(id)
		return k, err == nil && k.Valid() && k.ID == id
	}
	for _, id := range people {
		k, ok := lookup(id)
		if !ok {
			return Input{}, c.Invalid
		}
		in.People = append(in.People, k)
	}
	if target != "" {
		k, ok := lookup(target)
		if !ok {
			return Input{}, c.Invalid
		}
		in.Target = k
	}
	if cursor != "" {
		if page == nil {
			return Input{}, c.Invalid
		}
		through, before, err := page(cursor)
		if err != nil || through == 0 || before == 0 {
			return Input{}, c.Invalid
		}
		in.Through, in.Before = through, before
	}
	resource := in.Call
	if resource == "" {
		resource = in.Room
	}
	if resource == "" {
		resource = "history"
	}
	in.Cmd = c.Command{
		Actor: c.Key{ID: t.Scope.Account, Generation: t.Scope.Generation},
		ID: key, Kind: schema.kind, Resource: resource,
	}
	canonical, err := json.Marshal(in)
	if err != nil {
		return Input{}, c.Invalid
	}
	sum := sha256.Sum256(canonical)
	in.Cmd.ContentBinding = hex.EncodeToString(sum[:])
	return in, nil
}
