package m4flow

import (
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"ultratel.local/chat/internal/calls"
	c "ultratel.local/chat/internal/chatcore"
)

const publicMaxInt = 1<<53 - 1

func publicText(s string) bool {
	return utf8.ValidString(s) && utf8.RuneCountInString(s) <= 192 && strings.TrimSpace(s) != "" && strings.IndexFunc(s, unicode.IsControl) < 0
}

func publicMode(mode string) bool {
	return mode == "audio" || mode == "video"
}

func PublicCall(s State) (map[string]any, error) {
	if !publicText(s.Call) || !publicText(s.Room) || !publicMode(s.Mode) || s.Revision == 0 || s.Revision > publicMaxInt || s.Seat > publicMaxInt {
		return nil, c.Invalid
	}
	switch s.Phase {
	case "ringing", "connecting", "active", "reconnecting", "ended":
	default:
		return nil, c.Invalid
	}
	limit := 2
	if s.Group {
		limit = 20
		if s.Mode == "video" {
			limit = 10
		}
	}
	if len(s.Participants) > limit || s.Seat == 0 && (len(s.Participants) != 0 || s.Requester != (c.Key{})) {
		return nil, c.Invalid
	}
	keys := make([]c.Key, 0, len(s.Participants))
	for k, v := range s.Participants {
		if !k.Valid() || !publicText(k.ID) {
			return nil, c.Invalid
		}
		switch v.Role {
		case "owner", "deputy", "member", "caller", "peer":
		default:
			return nil, c.Invalid
		}
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i].ID < keys[j].ID })
	participants := make([]map[string]any, 0, len(keys))
	for i, k := range keys {
		if i > 0 && keys[i-1].ID == k.ID {
			return nil, c.Stale
		}
		v := s.Participants[k]
		participants = append(participants, map[string]any{
			"id": k.ID, "mic": v.Mic, "camera": v.Camera, "role": v.Role,
		})
	}
	out := map[string]any{
		"call": s.Call, "revision": s.Revision, "room": s.Room, "mode": s.Mode,
		"phase": s.Phase, "group": s.Group, "participants": participants,
	}
	if s.Seat != 0 {
		out["seat"] = s.Seat
	}
	if s.Requester != (c.Key{}) {
		if !s.Requester.Valid() || !publicText(s.Requester.ID) {
			return nil, c.Invalid
		}
		if _, ok := s.Participants[s.Requester]; !ok {
			return nil, c.Stale
		}
		out["requester"] = s.Requester.ID
	}
	return out, nil
}

func PublicHistory(p calls.Page, cursor func(through, before uint64) (string, error)) (map[string]any, error) {
	if p.Through > publicMaxInt || len(p.Items) > 100 {
		return nil, c.Invalid
	}
	items := make([]map[string]any, 0, len(p.Items))
	seen := make(map[string]bool, len(p.Items))
	previous := p.Through + 1
	for _, v := range p.Items {
		if !publicText(v.Call) || !publicText(v.Room) || !publicText(v.Label) || !publicMode(v.Mode) || v.Seconds < 0 || v.Seconds > publicMaxInt {
			return nil, c.Invalid
		}
		if seen[v.Call] || v.Seq == 0 || v.Seq >= previous {
			return nil, c.Stale
		}
		seen[v.Call] = true
		previous = v.Seq
		if v.Direction != "in" && v.Direction != "out" {
			return nil, c.Invalid
		}
		switch v.Status {
		case "missed", "declined", "cancelled", "completed", "unanswered", "failed", "busy":
		default:
			return nil, c.Invalid
		}
		at := v.At.UTC()
		if at.IsZero() || at.Year() < 0 || at.Year() > 9999 {
			return nil, c.Invalid
		}
		items = append(items, map[string]any{
			"call": v.Call, "room": v.Room, "seq": v.Seq, "label": v.Label,
			"group": v.Group, "mode": v.Mode, "at": at.Format(time.RFC3339Nano),
			"seconds": v.Seconds, "direction": v.Direction, "status": v.Status,
		})
	}
	out := map[string]any{"items": items, "through": p.Through}
	if p.Next != 0 {
		if len(p.Items) != 100 || p.Next != previous || cursor == nil {
			return nil, c.Stale
		}
		token, err := cursor(p.Through, p.Next)
		if err != nil || !publicText(token) {
			return nil, c.Stale
		}
		out["cursor"] = token
	}
	return out, nil
}
