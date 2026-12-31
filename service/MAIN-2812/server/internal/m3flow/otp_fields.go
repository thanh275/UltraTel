package m3flow

import (
	"strings"
	"unicode"
	"unicode/utf8"

	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/identity"
)

func otpNext(b identity.Binding) string {
	for _, value := range []string{b.FlowID, b.Device, b.DestinationRef, b.ChallengeID} {
		if value == "" || !utf8.ValidString(value) || strings.TrimSpace(value) != value || strings.IndexFunc(value, unicode.IsControl) >= 0 {
			return ""
		}
	}
	switch b.Channel {
	case identity.SMS:
		switch b.Purpose {
		case identity.Signup, identity.Replace:
			return "email"
		case identity.Phone:
			return "edit"
		}
	case identity.Mail:
		switch b.Purpose {
		case identity.Signup, identity.Replace:
			return "profile"
		case identity.Login:
			return "pin"
		case identity.Email, identity.OpenPIN, identity.ErasePIN:
			return "edit"
		}
	}
	return ""
}

func OTPFields(e EntryEvidence, b identity.Binding) (string, error) {
	fields, err := e.commandFields()
	next := otpNext(b)
	if err != nil || next == "" || fields["purpose"] != string(b.Purpose) {
		return "", c.Denied
	}
	switch e.Operation {
	case "beginEdit":
		if next != "edit" {
			return "", c.Denied
		}
	case "sendOTP", "checkOTP":
		if fields["flow_id"] != b.FlowID || fields["channel"] != string(b.Channel) {
			return "", c.Denied
		}
		if e.Operation == "checkOTP" {
			if fields["challenge_id"] != b.ChallengeID {
				return "", c.Denied
			}
			return fields["proof"].(string), nil
		}
	default:
		return "", c.Denied
	}
	return "", nil
}

func OTPReceipt(op string, b identity.Binding, fields map[string]any) error {
	out, err := projectEntry(op, fields)
	next := otpNext(b)
	if err != nil || next == "" {
		return c.Denied
	}
	switch op {
	case "beginEdit":
		if next != "edit" || out["flow_id"] != b.FlowID || out["next"] != string(b.Channel) || out["challenge_id"] != b.ChallengeID {
			return c.Denied
		}
	case "sendOTP":
		if out["challenge_id"] != b.ChallengeID {
			return c.Denied
		}
	case "checkOTP":
		if out["next"] != next {
			return c.Denied
		}
	default:
		return c.Denied
	}
	return nil
}
