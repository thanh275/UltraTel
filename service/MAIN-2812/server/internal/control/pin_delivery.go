package control

import (
	"context"
	"sync"
	"time"

	"ultratel.local/chat/internal/devices"
	"ultratel.local/chat/internal/identity"
	"ultratel.local/chat/internal/notify"
)

// PINNoticeSource must exclusively claim the unique committed outbox ID,
// authenticate the exact recipient and broker, and fetch a fresh registry.
// Invoke send synchronously exactly once with the immutable original notice,
// keeping a live fence against revocation through delivery without holding a
// mutex across network I/O. Propagate send errors, release failed claims for
// later processing and mark delivered only on success. Never replay a completed
// claim or rebuild a notice. The broker must deduplicate by ID and session.
type PINNoticeSource interface {
	WithPINNotice(ctx context.Context, id string, send func(PINNoticeDelivery) error) error
}

type PINNoticeDelivery struct {
	Registry devices.Registry
	At       time.Time
	Alert    *notify.PINAlert
	Login    *LoginNotice
	Sink     notify.Channel
}

type pinNoticeChannel func(string, string, notify.Notice) error

func (send pinNoticeChannel) SendOnce(id, session string, notice notify.Notice) error {
	return send(id, session, notice)
}

// DeliverPINNotice consumes one committed notice inside the source's live fence.
func DeliverPINNotice(ctx context.Context, src PINNoticeSource, id string) error {
	if ctx == nil || ctx.Err() != nil || src == nil {
		return identity.Unavailable
	}
	if id == "" {
		return identity.Denied
	}

	var mu sync.Mutex
	var called, closed, duplicate, sent, finished bool
	var result error
	err := src.WithPINNotice(ctx, id, func(d PINNoticeDelivery) (deliveryErr error) {
		mu.Lock()
		if closed || called {
			duplicate = true
			mu.Unlock()
			return identity.Unavailable
		}
		called = true
		mu.Unlock()
		defer func() {
			mu.Lock()
			defer mu.Unlock()
			if closed || duplicate || (deliveryErr == nil && !sent) {
				deliveryErr = identity.Unavailable
			}
			result, finished = deliveryErr, true
		}()

		if ctx.Err() != nil || d.Sink == nil || d.At.IsZero() {
			return identity.Unavailable
		}
		if (d.Alert == nil) == (d.Login == nil) {
			return identity.Denied
		}
		var envelope notify.Envelope
		var to devices.Ticket
		var deliver func(devices.Registry, time.Time, notify.Channel) error
		if d.Alert != nil {
			alert := *d.Alert
			envelope, to = alert.Values()
			deliver = alert.Deliver
		} else {
			login := *d.Login
			envelope, to = login.Values()
			if envelope.Event.Kind != "new_device" {
				return identity.Denied
			}
			deliver = login.Deliver
		}
		if envelope.ID == "" || envelope.ID != id || envelope.Session == "" ||
			envelope.Session != to.Session || !d.Registry.Current(to) {
			return identity.Denied
		}
		for key, device := range d.Registry.Machines {
			if key != to.Scope.Device && device.Session == to.Session {
				return identity.Denied
			}
		}

		sink := pinNoticeChannel(func(eventID, session string, notice notify.Notice) error {
			mu.Lock()
			if closed || duplicate || finished || sent || ctx.Err() != nil {
				mu.Unlock()
				return identity.Unavailable
			}
			if eventID != id || session != to.Session {
				mu.Unlock()
				return identity.Denied
			}
			sent = true
			mu.Unlock()
			if err := d.Sink.SendOnce(eventID, session, notice); err != nil {
				if err == identity.Denied || err == identity.Stale {
					return identity.Denied
				}
				return identity.Unavailable
			}
			return nil
		})
		if err := deliver(d.Registry, d.At, sink); err != nil {
			if err == identity.Stale || err == identity.Denied {
				return identity.Denied
			}
			return identity.Unavailable
		}
		return nil
	})
	mu.Lock()
	defer mu.Unlock()
	closed = true
	if duplicate || (called && !finished) {
		return identity.Unavailable
	}
	if result != nil {
		return result
	}
	if err == identity.Stale || err == identity.Denied {
		return identity.Denied
	}
	if err != nil || !finished || !sent {
		return identity.Unavailable
	}
	return nil
}
