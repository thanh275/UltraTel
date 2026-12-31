package alerts

import (
	"strings"

	c "ultratel.local/chat/internal/chatcore"
	p "ultratel.local/chat/internal/profile"
)

// AlertSink must recheck the registry, joined consent, expiry, room access,
// ring eligibility and target at final send, and deduplicate by event ID and session.
// Handoff provides neither a delivery receipt nor permission to answer a call.
type AlertSink interface {
	Handoff(Target, Plan) error
}

// DispatchAlert requires a fresh trusted snapshot for each attempt.
func DispatchAlert(a c.Actor, t Target, d p.Directory, v Prefs, x Event, sink AlertSink) error {
	if sink == nil {
		return c.Unavailable
	}
	if t.Revision == 0 {
		return c.Invalid
	}
	for _, value := range []string{x.ID, t.Handle, t.Environment, t.Platform} {
		if value == "" || strings.TrimSpace(value) != value {
			return c.Invalid
		}
	}
	plan, err := DeliverAlert(a, t, d, v, x)
	if err != nil {
		return err
	}
	if plan.EventID != x.ID {
		return c.Denied
	}
	switch plan.Kind {
	case "ring":
		if x.Kind != "call" || x.From == x.To || strings.TrimSpace(plan.Caller) == "" ||
			!x.Expires.After(a.At) || plan.NeedsPIN != (a.Authorize() != nil) {
			return c.Denied
		}
	case "new_message":
		if (x.Kind != "message" && x.Kind != "reaction" && x.Kind != "joined") ||
			plan.Caller != "" || plan.NeedsPIN {
			return c.Denied
		}
	default:
		return c.Denied
	}
	return sink.Handoff(t, plan)
}
