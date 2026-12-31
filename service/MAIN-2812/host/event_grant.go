package host

import (
	"bytes"
	"encoding/json"
	"io"
	"regexp"
	"unicode/utf8"
)

var eventGrantOperation = regexp.MustCompile(`^[A-Za-z0-9_-]{1,96}$`)

// EventGrant is untrusted input. An independent protected consumer must
// atomically verify device, session and replay state and consume it exactly once.
// Never log or retain the proof.
type EventGrant struct {
	Environment, Operation, Cursor, Subscription, Proof string
	Generation                                         uint64
}

func (EventGrant) MarshalJSON() ([]byte, error) {
	return nil, errChatUnavailable
}

func validEventOpaque(s string, limit int) bool {
	if len(s) > limit {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// ParseEventGrant validates the frame format only and grants no authority.
func ParseEventGrant(frame []byte, environment string) (EventGrant, error) {
	if len(frame) == 0 || len(frame) > 12288 || !utf8.Valid(frame) || !originEnvironment.MatchString(environment) {
		return EventGrant{}, errChatUnavailable
	}
	dec := json.NewDecoder(bytes.NewReader(frame))
	dec.UseNumber()
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return EventGrant{}, errChatUnavailable
	}

	var grant EventGrant
	seen := make(map[string]bool, 6)
	for dec.More() {
		tok, err := dec.Token()
		key, ok := tok.(string)
		if err != nil || !ok || seen[key] {
			return EventGrant{}, errChatUnavailable
		}
		seen[key] = true
		value, err := dec.Token()
		if err != nil {
			return EventGrant{}, errChatUnavailable
		}
		if key == "generation" {
			number, ok := value.(json.Number)
			if !ok {
				return EventGrant{}, errChatUnavailable
			}
			n, err := number.Int64()
			if err != nil || n < 1 || n > 9007199254740991 {
				return EventGrant{}, errChatUnavailable
			}
			grant.Generation = uint64(n)
			continue
		}
		s, ok := value.(string)
		if !ok {
			return EventGrant{}, errChatUnavailable
		}
		switch key {
		case "environment":
			grant.Environment = s
		case "operation":
			grant.Operation = s
		case "cursor":
			grant.Cursor = s
		case "subscription":
			grant.Subscription = s
		case "proof":
			grant.Proof = s
		default:
			return EventGrant{}, errChatUnavailable
		}
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') || len(seen) != 6 {
		return EventGrant{}, errChatUnavailable
	}
	if _, err := dec.Token(); err != io.EOF {
		return EventGrant{}, errChatUnavailable
	}
	if grant.Environment != environment || !eventGrantOperation.MatchString(grant.Operation) ||
		(grant.Subscription != "control" && grant.Subscription != "sync") ||
		(grant.Subscription == "control" && grant.Cursor != "") ||
		!validEventOpaque(grant.Cursor, 1024) || grant.Proof == "" || !validEventOpaque(grant.Proof, 8192) {
		return EventGrant{}, errChatUnavailable
	}
	return grant, nil
}
