package m3flow

import (
	"encoding/json"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
)

const deviceMaxInteger = 9007199254740991

var deviceComponent = regexp.MustCompile(`^[A-Za-z0-9_-]{1,256}$`)

func deviceLabel(s string) bool {
	return utf8.ValidString(s) && strings.TrimSpace(s) != "" && utf8.RuneCountInString(s) <= 256 && strings.IndexFunc(s, unicode.IsControl) < 0
}

func decodeDeviceAction(body []byte, target, key string) (devices.Action, error) {
	if !deviceComponent.MatchString(target) || !deviceComponent.MatchString(key) {
		return devices.Action{}, chatcore.Invalid
	}
	fields, err := parseFields(body)
	var operation string
	a := devices.Action{Target: target}
	if err != nil || json.Unmarshal(fields["operation_id"], &operation) != nil || operation != key ||
		json.Unmarshal(fields["action"], &a.Kind) != nil || json.Unmarshal(fields["target_revision"], &a.Revision) != nil ||
		a.Revision == 0 || a.Revision > deviceMaxInteger {
		return devices.Action{}, chatcore.Invalid
	}
	switch a.Kind {
	case "rename":
		if len(fields) != 4 || json.Unmarshal(fields["name"], &a.Name) != nil || strings.IndexFunc(a.Name, unicode.IsControl) >= 0 {
			return devices.Action{}, chatcore.Invalid
		}
		a.Name = strings.TrimSpace(a.Name)
		if !deviceLabel(a.Name) {
			return devices.Action{}, chatcore.Invalid
		}
	case "lock", "unlock", "revoke", "revoke_others":
		if len(fields) != 3 {
			return devices.Action{}, chatcore.Invalid
		}
	default:
		return devices.Action{}, chatcore.Invalid
	}
	return a, nil
}

func deviceWireState(revoked, locked, pending bool) string {
	switch {
	case revoked:
		return "revoked"
	case locked:
		return "locked"
	case pending:
		return "pending"
	default:
		return "active"
	}
}

func deviceMillis(t time.Time) (int64, bool) {
	t = t.UTC()
	if t.Unix() < 0 || t.Unix() > deviceMaxInteger/1000 {
		return 0, false
	}
	ms := t.UnixMilli()
	return ms, ms > 0 && ms <= deviceMaxInteger
}

func encodeDeviceList(items []devices.View) (map[string]any, error) {
	rows := make([]map[string]any, 0, len(items))
	seen := make(map[string]bool, len(items))
	current := false
	for _, item := range items {
		info := item.Info
		lastSeen, ok := deviceMillis(info.LastSeen)
		if !ok || !deviceComponent.MatchString(item.ID) || seen[item.ID] ||
			item.Revision == 0 || item.Revision > deviceMaxInteger || item.Failures > deviceMaxInteger ||
			!deviceLabel(info.Name) || !deviceLabel(info.OS) || !deviceLabel(info.Build) || !deviceLabel(info.IP) ||
			(!info.Platform.Mobile() && !info.Platform.Desktop()) {
			return nil, chatcore.Invalid
		}
		seen[item.ID] = true
		if item.Current {
			if current || item.Remote || item.Revoked || item.Pending {
				return nil, chatcore.Invalid
			}
			current = true
		}
		row := map[string]any{
			"id": item.ID, "name": info.Name, "platform": string(info.Platform),
			"os": info.OS, "build": info.Build, "last_seen": lastSeen, "ip": info.IP,
			"state": deviceWireState(item.Revoked, item.Remote, item.Pending),
			"failures": item.Failures, "revision": item.Revision, "current": item.Current,
			"locked": item.Remote, "revoked": item.Revoked, "pending": item.Pending,
		}
		if !info.LoginAt.IsZero() {
			loginAt, ok := deviceMillis(info.LoginAt)
			if !ok {
				return nil, chatcore.Invalid
			}
			row["login_at"] = loginAt
		}
		if info.Region != "" {
			if !deviceLabel(info.Region) {
				return nil, chatcore.Invalid
			}
			row["region"] = info.Region
		}
		rows = append(rows, row)
	}
	if !current {
		return nil, chatcore.Invalid
	}
	return map[string]any{"items": rows}, nil
}

func encodeDeviceResult(item devices.Device) (map[string]any, error) {
	if item.Revision == 0 || item.Revision > deviceMaxInteger {
		return nil, chatcore.Invalid
	}
	pending := item.PendingRetry() || item.Session == "" && item.Attempts.Failures > 0 && !item.Revoked
	return map[string]any{
		"revision": item.Revision,
		"state":    deviceWireState(item.Revoked, item.Remote, pending),
	}, nil
}
