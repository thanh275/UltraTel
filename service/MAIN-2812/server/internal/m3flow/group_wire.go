package m3flow

import (
	"bytes"
	"encoding/json"
	"strings"
	"unicode"
	"unicode/utf8"

	c "ultratel.local/chat/internal/chatcore"
)

type GroupInput struct {
	Operation, Profile, Group, Invitation, Target, Channel, Action, Setting, Value string
	Version, DurationSeconds                                                       uint64
	Enabled, Confirmed                                                             bool
}

func parseGroupInput(op string, body []byte) (GroupInput, error) {
	fields, err := parseFields(body)
	if err != nil {
		return GroupInput{}, c.Invalid
	}
	read := func(name string, dst any) bool {
		raw, ok := fields[name]
		if !ok || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) || json.Unmarshal(raw, dst) != nil {
			return false
		}
		if s, ok := dst.(*string); ok {
			if *s == "" || strings.TrimSpace(*s) != *s || !utf8.ValidString(*s) {
				return false
			}
			for _, r := range *s {
				if r == utf8.RuneError || unicode.IsControl(r) {
					return false
				}
			}
		}
		delete(fields, name)
		return true
	}
	x := GroupInput{Operation: op}
	valid := false
	switch op {
	case "createGroup":
		valid = read("profile", &x.Profile)
	case "previewGroup":
		valid = read("group", &x.Group) && read("invitation", &x.Invitation)
	case "joinGroup", "groupAction":
		if !read("group", &x.Group) || !privateRouteID.MatchString(x.Group) || !read("version", &x.Version) || x.Version == 0 || x.Version >= 9007199254740991 {
			return GroupInput{}, c.Invalid
		}
		if op == "joinGroup" {
			if !read("channel", &x.Channel) {
				return GroupInput{}, c.Invalid
			}
			switch x.Channel {
			case "link", "qr", "share":
				valid = read("invitation", &x.Invitation)
			case "contact", "username", "phone", "approve", "reject":
				valid = read("target", &x.Target)
			}
			break
		}
		if !read("action", &x.Action) {
			return GroupInput{}, c.Invalid
		}
		switch x.Action {
		case "remove", "ban", "unban", "unmute", "promote", "demote", "transfer":
			valid = read("target", &x.Target)
		case "mute":
			valid = read("target", &x.Target) && read("durationSeconds", &x.DurationSeconds) && x.DurationSeconds <= 9223372036
		case "policy":
			if read("enabled", &x.Enabled) && read("setting", &x.Setting) {
				switch x.Setting {
				case "text", "image", "video", "file", "voice", "link", "emoji", "poll", "call", "invite", "adminsOnly":
					valid = true
				}
			}
		case "approval", "history":
			valid = read("enabled", &x.Enabled)
		case "disband":
			valid = read("confirmed", &x.Confirmed) && x.Confirmed
		case "rename", "avatar", "description", "timer", "pin":
			valid = read("value", &x.Value)
		case "leave", "rotate", "clear":
			valid = true
		}
	}
	if !valid || len(fields) != 0 {
		return GroupInput{}, c.Invalid
	}
	return x, nil
}

// A trusted issuer stages typed inputs, while HTTP supplies raw fields.
// Both paths must obey the same shape and reject unrelated values.
// Reconstruct present fields before using the same closed wire schema.
// A typed false switch and a zero-duration mute are intentional values.
// Creation has a server-derived group ID, which never belongs on the wire.
func validateGroupWrite(in GroupInput) error {
	if !privateRouteID.MatchString(in.Group) || in.Operation == "previewGroup" {
		return c.Invalid
	}
	fields := make(map[string]any)
	for k, v := range map[string]string{"profile": in.Profile, "invitation": in.Invitation, "target": in.Target,
		"channel": in.Channel, "action": in.Action, "setting": in.Setting, "value": in.Value} {
		if v != "" {
			fields[k] = v
		}
	}
	if in.Operation != "createGroup" {
		fields["group"] = in.Group
	}
	if in.Version != 0 {
		fields["version"] = in.Version
	}
	if in.Action == "mute" || in.DurationSeconds != 0 {
		fields["durationSeconds"] = in.DurationSeconds
	}
	if in.Action == "policy" || in.Action == "approval" || in.Action == "history" || in.Enabled {
		fields["enabled"] = in.Enabled
	}
	if in.Confirmed {
		fields["confirmed"] = true
	}
	data, err := json.Marshal(fields)
	if err != nil {
		return c.Invalid
	}
	got, err := parseGroupInput(in.Operation, data)
	if in.Operation == "createGroup" {
		got.Group = in.Group
	}
	if err != nil || got != in {
		return c.Invalid
	}
	return nil
}
