package host

import (
	"encoding/json"
	"strings"
	"time"
	"unicode/utf8"
)

// sesReport requires an independently authenticated SNS message. The caller
// must map the verified address to an opaque reference before returning it.
func sesReport(raw []byte, account, identityARN, sender, set string, published time.Time) (address, reason string, observed time.Time, err error) {
	if len(raw) > 256<<10 || !utf8.Valid(raw) || len(account) != 12 ||
		!sesMailbox(sender) || !sesConfigSet.MatchString(set) ||
		published.IsZero() || published.After(time.Now()) {
		return "", "", time.Time{}, errChatUnavailable
	}
	for i := range account {
		if account[i] < '0' || account[i] > '9' {
			return "", "", time.Time{}, errChatUnavailable
		}
	}
	prefix := "arn:aws:ses:ap-southeast-1:" + account + ":identity/"
	if !strings.HasPrefix(identityARN, prefix) || len(identityARN) == len(prefix) {
		return "", "", time.Time{}, errChatUnavailable
	}

	text := func(value json.RawMessage) string {
		var s string
		if json.Unmarshal(value, &s) != nil {
			return ""
		}
		return s
	}
	only := func(value json.RawMessage) json.RawMessage {
		var items []json.RawMessage
		if json.Unmarshal(value, &items) != nil || len(items) != 1 {
			return nil
		}
		return items[0]
	}

	event := wakeObject(raw)
	mail := wakeObject(event["mail"])
	tags := wakeObject(mail["tags"])
	if text(mail["source"]) != sender || text(mail["sendingAccountId"]) != account ||
		text(mail["sourceArn"]) != identityARN || text(mail["messageId"]) == "" ||
		text(only(tags["ses:configuration-set"])) != set {
		return "", "", time.Time{}, errChatUnavailable
	}

	var branch map[string]json.RawMessage
	var recipients string
	switch text(event["eventType"]) {
	case "Bounce":
		branch = wakeObject(event["bounce"])
		if _, exists := event["complaint"]; exists || text(branch["bounceType"]) != "Permanent" {
			return "", "", time.Time{}, errChatUnavailable
		}
		reason, recipients = "bounce", "bouncedRecipients"
	case "Complaint":
		if _, exists := event["bounce"]; exists {
			return "", "", time.Time{}, errChatUnavailable
		}
		branch = wakeObject(event["complaint"])
		reason, recipients = "complaint", "complainedRecipients"
	default:
		return "", "", time.Time{}, errChatUnavailable
	}

	recipient := wakeObject(only(branch[recipients]))
	address = text(recipient["emailAddress"])
	if text(branch["feedbackId"]) == "" || !sesMailbox(address) ||
		address != text(only(mail["destination"])) {
		return "", "", time.Time{}, errChatUnavailable
	}
	sent, err := time.Parse(time.RFC3339Nano, text(mail["timestamp"]))
	if err != nil || sent.IsZero() {
		return "", "", time.Time{}, errChatUnavailable
	}
	observed, err = time.Parse(time.RFC3339Nano, text(branch["timestamp"]))
	if err != nil || observed.IsZero() || observed.Before(sent) || observed.After(published) {
		return "", "", time.Time{}, errChatUnavailable
	}
	return address, reason, observed, nil
}
