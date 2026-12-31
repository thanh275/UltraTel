package m3flow

import (
	"unicode"
	"unicode/utf8"

	c "ultratel.local/chat/internal/chatcore"
)

func projectEntry(op string, fields map[string]any) (map[string]any, error) {
	var required, optional []string
	state, _ := fields["state"].(string)
	next, _ := fields["next"].(string)
	switch op {
	case "startAuth", "beginEdit":
		if next != "sms" && next != "email" {
			return nil, c.Denied
		}
		required = []string{"flow_id", "next", "expires_at"}
		if op == "beginEdit" {
			challenge, ok := fields["challenge_id"].(string)
			if !ok || len(challenge) < 1 || len(challenge) > 96 {
				return nil, c.Denied
			}
			for _, ch := range challenge {
				if !(ch >= 'A' && ch <= 'Z' || ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9' || ch == '_' || ch == '-') {
					return nil, c.Denied
				}
			}
			required = append(required, "retry_at", "challenge_id")
		} else {
			optional = []string{"retry_at"}
		}
	case "changeIdentity":
		if state != "committed" {
			return nil, c.Denied
		}
		required = []string{"revision", "state"}
	case "sendOTP":
		required = []string{"challenge_id", "expires_at", "retry_at"}
	case "checkOTP":
		switch next {
		case "email", "profile", "pin", "edit":
		default:
			return nil, c.Denied
		}
		required = []string{"next", "revision"}
	case "register":
		switch state {
		case "pending":
			required = []string{"state"}
		case "committed":
			required = []string{"state", "account_id", "generation"}
		default:
			return nil, c.Denied
		}
	case "createQR":
		required = []string{"challenge_id", "expires_at"}
	case "approveQR", "cancelAuth":
		required = []string{"state"}
	case "claimQR":
		if next != "pin" {
			return nil, c.Denied
		}
		required = []string{"flow_id", "next"}
	case "unlock":
		required = []string{"state", "server_time", "control_revision"}
		switch state {
		case "open":
			required = append(required, "epoch", "generation", "pin_epoch")
		case "timed":
			required = append(required, "locked_until")
		case "locked", "revoked", "wrong", "start_over", "unavailable":
		default:
			return nil, c.Denied
		}
	case "restart":
		required = []string{"state"}
		optional = []string{"receipt_id", "generation", "cutover_seq"}
	case "refreshLocked":
		required = []string{"state", "control_revision", "server_time"}
		switch state {
		case "timed":
			required = append(required, "locked_until")
		case "pin", "remote", "revoked":
		default:
			return nil, c.Denied
		}
	case "restartAccount":
		required = []string{"receipt", "cutoverSeq", "generation", "account", "operation", "device"}
	default:
		return nil, c.Denied
	}

	for _, key := range optional {
		if _, ok := fields[key]; ok {
			required = append(required, key)
		}
	}
	if len(fields) != len(required) {
		return nil, c.Denied
	}
	out := make(map[string]any, len(required))
	for _, key := range required {
		switch key {
		case "expires_at", "retry_at", "revision", "generation", "locked_until", "epoch", "server_time", "control_revision", "pin_epoch", "cutover_seq", "cutoverSeq":
			n, ok := fields[key].(int64)
			if !ok || n < 1 || n > 9007199254740991 {
				return nil, c.Denied
			}
			out[key] = n
		default:
			s, ok := fields[key].(string)
			if !ok || !utf8.ValidString(s) || utf8.RuneCountInString(s) > 256 {
				return nil, c.Denied
			}
			visible := false
			for _, ch := range s {
				if unicode.IsControl(ch) {
					return nil, c.Denied
				}
				if unicode.IsGraphic(ch) && !unicode.IsSpace(ch) {
					visible = true
				}
			}
			if !visible {
				return nil, c.Denied
			}
			out[key] = s
		}
	}
	if until, ok := out["locked_until"].(int64); ok && until <= out["server_time"].(int64) {
		return nil, c.Denied
	}
	return out, nil
}
