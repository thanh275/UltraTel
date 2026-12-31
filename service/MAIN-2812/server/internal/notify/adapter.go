package notify

import (
	"time"
	"ultratel.local/chat/internal/devices"
	"ultratel.local/chat/internal/identity"
)

// Exactly one recipient per durable outbox delivery. Transport rechecks permissions
// and deduplicates (eventID, session) when committing to its own channel.
type Envelope struct {
	ID, Session string
	Event       devices.Event
}
type Notice struct {
	Kind, Target     string
	Revision, FailNo uint64
	Private          bool
}
type Channel interface {
	SendOnce(id, session string, notice Notice) error
}

func Deliver(r devices.Registry, e Envelope, to devices.Ticket, at time.Time, sink Channel) error {
	ev := e.Event
	d, ok := r.Machines[ev.Target]
	if sink == nil || at.IsZero() || e.ID == "" || !ok || d.ID != ev.Target || e.Session == "" || e.Session != to.Session || ev.Account != r.Owner.ID || ev.Generation != r.Owner.Generation || ev.Revision == 0 || ev.Revision != d.Revision || !to.Scope.Valid() || to.Scope != r.Scope(to.Scope.Device) {
		return identity.Stale
	}
	if ev.Kind != "wrong_pin" && (ev.FailNo != 0 || d.Session == "") {
		return identity.Denied
	}
	switch ev.Kind {
	case "locked", "released", "revoked":
		if to.Scope.Device != d.ID || d.Session != e.Session || ev.Kind == "locked" && (!d.Remote || d.Revoked) || ev.Kind == "released" && (d.Remote || d.Revoked) || ev.Kind == "revoked" && !d.Revoked {
			return identity.Denied
		}
		// A wake-up is not permission to unlock, reconnect or send content.
		return sink.SendOnce(e.ID, e.Session, Notice{Kind: "refresh_control"})
	case "policy_changed":
		// Recipients must re-read control on the updated session; they have no
		// content permission. Never ship the new policy or old credentials.
		if !r.Current(to) || to.Scope.Device == ev.Target || r.Machines[to.Scope.Device].Remote || d.Revoked || ev.FailNo != 0 {
			return identity.Denied
		}
		return sink.SendOnce(e.ID, e.Session, Notice{Kind: "refresh_control"})
	case "wrong_pin", "new_device", "identity_changed", "renamed":
		if !r.Current(to) || r.Machines[to.Scope.Device].Remote || ev.Target == to.Scope.Device {
			return identity.Denied
		}
		// A revoked target is eligible only as the subject of an authenticated
		// failed-login warning. Never wake the old channel or pass its ticket.
		if d.Revoked && (ev.Kind != "wrong_pin" || !d.PendingRetry() || d.Remote || !d.Attempts.For(r.Scope(ev.Target)) ||
			at.Before(time.UnixMicro(d.Attempts.RevokedFailureAt)) || ev.FailNo > d.Attempts.Failures) {
			return identity.Denied
		}
		if ev.Kind == "wrong_pin" && !(ev.FailNo == 1 || ev.FailNo == 2 || ev.FailNo == 5 || ev.FailNo == 10 || ev.FailNo >= 15) {
			return identity.Denied
		}
		if !r.Authorize(to, at) {
			return sink.SendOnce(e.ID, e.Session, Notice{Kind: "new_message"})
		}
		return sink.SendOnce(e.ID, e.Session, Notice{Kind: ev.Kind, Target: d.ID, Revision: d.Revision, FailNo: ev.FailNo, Private: true})
	default:
		return identity.Denied
	}
}
