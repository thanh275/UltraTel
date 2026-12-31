package m5runtime

import (
	"context"
	"time"
	"unicode"
	"unicode/utf8"

	"ultratel.local/chat/internal/alerts"
	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/contacts"
	"ultratel.local/chat/internal/control"
	"ultratel.local/chat/internal/devices"
	"ultratel.local/chat/internal/m3flow"
	"ultratel.local/chat/internal/m4flow"
)

// ChatDeliveries routes private in-process outbox events. All providers must
// be trusted and bound to the same protected environment. They must maintain
// a live revocation fence through commit or handoff and enforce atomic
// idempotency for each event and its exact target. Never retry ambiguous sends.
type ChatDeliveries struct {
	Environment string
	Snapshot    m3flow.AlertSnapshot
	Stage       alerts.StageAlert
	NoticeActor m3flow.LockSession
	Wake         func(context.Context, devices.Ticket, string) error
	MailFeedback func(context.Context, string) error
	Join         contacts.RegistrationJoin
	Device      alerts.DeviceDelivery
	PIN         control.PINNoticeSource
	Ring        m4flow.RingDelivery
	Notice      m4flow.NoticeDelivery
}

func (d ChatDeliveries) configured(h *ChatHost) bool {
	return h != nil && h.ChatDB != nil && h.Catalog != nil &&
		d.Environment != "" && d.Environment == h.Catalog.environment &&
		!nilChatPort(h.Verify) && !nilChatPort(d.Snapshot) && !nilChatPort(d.Stage) &&
		(d.NoticeActor == nil) == (d.Wake == nil) &&
		d.Join.DB == h.ChatDB && !nilChatPort(d.Join.Directory) && !nilChatPort(d.Join.Host) &&
		!nilChatPort(d.Join.Claim) && !nilChatPort(d.Join.Finish) &&
		!nilChatPort(d.Device.Load) && !nilChatPort(d.Device.Send) &&
		!nilChatPort(d.PIN) && !nilChatPort(d.Ring.Load) && !nilChatPort(d.Ring.Offer) &&
		!nilChatPort(d.Notice.Load) && !nilChatPort(d.Notice.Offer)
}

// deliver accepts intentional stage and join no-ops. Success is not proof of delivery.
func (d ChatDeliveries) deliver(ctx context.Context, h *ChatHost, api m3flow.M2API, e ChatEvent) error {
	live := func() bool {
		return !nilChatPort(ctx) && ctx.Err() == nil && d.configured(h) &&
			h.Catalog.validAt(time.Now()) && api.DB == h.ChatDB &&
			!nilChatPort(api.Authority) && api.Authority.Environment() == d.Environment
	}
	if !live() || e.ID == "" || len(e.ID) > 512 || !utf8.ValidString(e.ID) {
		return unavailable
	}
	for _, r := range e.ID {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return unavailable
		}
	}

	validTicket := e.Ticket.Scope.Valid() && e.Ticket.Session != "" && e.Ticket.Epoch != 0
	plain := e.Ticket == (devices.Ticket{}) && e.Revision == 0
	var err error
	switch e.Kind {
	case "stage":
		if !validTicket || e.Revision != 0 {
			return unavailable
		}
		if d.NoticeActor == nil {
			_, err = api.StageNotification(ctx, e.Ticket, e.ID, h.Verify, d.Snapshot, d.Stage)
			break
		}
		_, err = api.StageWake(ctx, e.Ticket, e.ID, h.Verify, d.Snapshot, d.Stage, d.NoticeActor)
		if err == c.Denied {
			err = nil
			break
		}
		if err != nil || !live() {
			return unavailable
		}
		err = d.Wake(ctx, e.Ticket, e.ID)
	case "mail-feedback":
		if !plain || d.MailFeedback == nil || !live() {
			return unavailable
		}
		err = d.MailFeedback(ctx, e.ID)
	case "join":
		if !plain {
			return unavailable
		}
		_, err = d.Join.Deliver(ctx, e.ID)
	case "device":
		if !plain {
			return unavailable
		}
		err = d.Device.Deliver(ctx, e.ID)
	case "pin":
		if !plain {
			return unavailable
		}
		err = control.DeliverPINNotice(ctx, d.PIN, e.ID)
	case "ring":
		if !validTicket || e.Revision == 0 {
			return unavailable
		}
		err = d.Ring.Deliver(ctx, e.ID, e.Revision, e.Ticket)
	case "call":
		if !validTicket || e.Revision == 0 {
			return unavailable
		}
		err = d.Notice.Deliver(ctx, d.Environment, e.ID, e.Revision, e.Ticket)
	default:
		return unavailable
	}
	if !live() || err != nil {
		return unavailable
	}
	return nil
}
