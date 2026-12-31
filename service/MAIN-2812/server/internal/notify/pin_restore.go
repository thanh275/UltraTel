package notify

import (
	"ultratel.local/chat/internal/devices"
	"ultratel.local/chat/internal/identity"
)

// RestorePINAlert is for the authenticated, decrypted outbox only. Keep
// the original event and session, including their original revisions.
// Deliver will separately recheck the current registry at handoff.
func RestorePINAlert(e Envelope, to devices.Ticket) (PINAlert, error) {
	ev, s := e.Event, to.Scope
	n := ev.FailNo
	if e.ID == "" || e.Session == "" || e.Session != to.Session || to.Epoch == 0 || !s.Valid() || ev.Kind != "wrong_pin" ||
		ev.Account != s.Account || ev.Generation != s.Generation || ev.Target == "" || ev.Target == s.Device || ev.Revision == 0 ||
		!(n == 1 || n == 2 || n == 5 || n == 10 || n >= 15) {
		return PINAlert{}, identity.Denied
	}
	return PINAlert{envelope: e, to: to}, nil
}
