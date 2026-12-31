package m3flow

import (
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
)

// ObjectResult comes from a trusted current authorized postcommit lookup
// for the exact stored operation and session, never from client input.
type ObjectResult struct {
	Ticket                             devices.Ticket
	Receipt                            c.Receipt
	Current                            bool
	Object, Permit, Reference, Source string
	Deadline                           time.Time
	Version                            uint64
}

func ObjectReply(t devices.Ticket, cmd c.Command, receipt c.Receipt, result ObjectResult, now time.Time) (map[string]any, error) {
	const maxSafe = 1<<53 - 1
	actor := c.Key{ID: t.Scope.Account, Generation: t.Scope.Generation}
	if !t.Scope.Valid() || t.Session == "" || t.Epoch == 0 || !actor.Valid() ||
		cmd.Actor != actor || cmd.ID == "" || cmd.Resource == "" || cmd.ContentBinding == "" ||
		receipt.Command != cmd || receipt.EventID == "" || receipt.Subject == "" ||
		now.IsZero() || receipt.At.IsZero() || receipt.At.After(now) ||
		receipt.Seq == 0 || receipt.Seq > maxSafe || receipt.Revision == 0 || receipt.Revision > maxSafe ||
		!result.Current || result.Ticket != t || result.Receipt != receipt {
		return nil, c.Denied
	}
	if cmd.Kind == "publishAttachment" {
		if result.Reference == "" || result.Reference == result.Source {
			return nil, c.Invalid
		}
		return map[string]any{"receipt": receipt.EventID, "reference": result.Reference, "sequence": receipt.Seq}, nil
	}
	if result.Object != cmd.Resource || receipt.Subject != cmd.Resource {
		return nil, c.Denied
	}
	switch cmd.Kind {
	case "beginObject", "signPart":
		if !result.Deadline.After(now) {
			return nil, c.Stale
		}
		deadline := result.Deadline.UTC().Format(time.RFC3339Nano)
		if cmd.Kind == "beginObject" {
			return map[string]any{"object": result.Object, "deadline": deadline}, nil
		}
		if result.Deadline.After(now.Add(5*time.Minute)) || result.Permit == "" ||
			!utf8.ValidString(result.Permit) || strings.IndexFunc(result.Permit, unicode.IsControl) >= 0 {
			return nil, c.Invalid
		}
		return map[string]any{"permit": result.Permit, "deadline": deadline}, nil
	case "finishObject":
		if result.Version == 0 || result.Version > maxSafe {
			return nil, c.Invalid
		}
		return map[string]any{"object": result.Object, "version": result.Version}, nil
	default:
		return nil, c.Invalid
	}
}
