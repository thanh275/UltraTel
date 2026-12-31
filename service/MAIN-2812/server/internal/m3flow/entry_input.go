package m3flow

import (
	"encoding/json"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	c "ultratel.local/chat/internal/chatcore"
)

func validEntryEscapes(body []byte) bool {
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

func parseEntry(op, key string, body []byte) (map[string]any, error) {
	if len(body) == 0 || len(body) > 65536 || len(key) == 0 || len(key) > 256 {
		return nil, c.Invalid
	}
	for i := 0; i < len(key); i++ {
		if key[i] < 0x21 || key[i] > 0x7e || key[i] == ',' {
			return nil, c.Invalid
		}
	}

	const otp = "flow_id purpose/login,signup,new_owner,change_phone,change_email,change_open,change_erase channel/sms,email"
	var schema string
	switch op {
	case "startAuth":
		schema = "purpose/login,signup,new_owner phone platform/IP,AN,PA,TA,MC,WN,WB device_public_id"
	case "sendOTP":
		schema = otp + " destination_ref?"
	case "checkOTP":
		schema = otp + " challenge_id proof/p"
	case "register":
		schema = "flow_id display_name username credential_envelopes/p invite_ref?"
	case "createQR":
		schema = "platform/MC,WN,WB device_public_id binding"
	case "approveQR":
		schema = "challenge_id binding decision"
	case "claimQR":
		schema = "challenge_id binding proof/p"
	case "cancelAuth":
		schema = "flow_id"
	case "unlock":
		schema = "flow_id? revision/i proof/p"
	case "restart", "restartAccount":
		schema = "generation/i protected_authorization/p"
	case "beginEdit":
		schema = "purpose/change_phone,change_email,change_open,change_erase proof/p revision/i target_ref?"
	case "changeIdentity":
		schema = "flow_id purpose/change_phone,change_email,change_open,change_erase revision/i proof/p credential_envelopes?/p"
	case "refreshLocked":
	default:
		return nil, c.Invalid
	}

	if !validEntryEscapes(body) {
		return nil, c.Invalid
	}
	fields, err := parseFields(body)
	if err != nil {
		return nil, c.Invalid
	}
	out := make(map[string]any, len(fields))
	for _, spec := range strings.Fields("operation_id " + schema) {
		name, kind, _ := strings.Cut(spec, "/")
		optional := strings.HasSuffix(name, "?")
		name = strings.TrimSuffix(name, "?")
		raw, present := fields[name]
		if !present {
			if optional {
				continue
			}
			return nil, c.Invalid
		}
		if kind == "i" {
			var n int64
			if json.Unmarshal(raw, &n) != nil || n < 1 || n > 9007199254740991 {
				return nil, c.Invalid
			}
			out[name] = n
			continue
		}
		var value string
		if json.Unmarshal(raw, &value) != nil || strings.TrimSpace(value) == "" || strings.IndexFunc(value, unicode.IsControl) >= 0 {
			return nil, c.Invalid
		}
		limit := 256
		if kind == "p" {
			limit = 8192
		} else if kind != "" {
			matched := false
			for _, allowed := range strings.Split(kind, ",") {
				if value == allowed {
					matched = true
					break
				}
			}
			if !matched {
				return nil, c.Invalid
			}
		}
		if utf8.RuneCountInString(value) > limit {
			return nil, c.Invalid
		}
		out[name] = value
	}
	if len(out) != len(fields) || out["operation_id"] != key {
		return nil, c.Invalid
	}
	if op == "changeIdentity" {
		_, present := out["credential_envelopes"]
		if present != (out["purpose"] == "change_open" || out["purpose"] == "change_erase") {
			return nil, c.Invalid
		}
	}
	if op == "startAuth" && out["purpose"] != "login" {
		switch out["platform"] {
		case "IP", "AN", "PA", "TA":
		default:
			return nil, c.Invalid
		}
	}
	if (op == "sendOTP" || op == "checkOTP") && out["purpose"] == "login" && out["channel"] != "email" {
		return nil, c.Invalid
	}
	return out, nil
}
