package m4flow

import (
	"context"
	"reflect"
	"strings"
	"unicode"
	"unicode/utf8"

	"ultratel.local/chat/internal/access"
	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
	"ultratel.local/chat/internal/rtc"
)

const maxNoticeInteger = 1<<53 - 1

// NoticeProjection is the complete device-visible nonring payload.
type NoticeProjection struct {
	Sequence       uint64
	Kind, Call     string
	Revision       uint64
	Seat           uint64
	RevokedThrough uint64
}

// NoticeLease holds one immutable committed outbox claim at trusted actor time.
type NoticeLease struct {
	Environment string
	ID          string
	Actor       c.Actor
	Notice      Notice
	Sequence    uint64
	Binding     rtc.Binding
	Fence       rtc.Fence
	// Current must bind the entire immutable claim, including the exact event,
	// payload, actor, ticket, seat, corresponding Delta.Drop fence, sequence,
	// target and subscriber. Under lock it must revalidate the verified event,
	// lifetime, audience membership, policy, device and authority, explicitly
	// authorizing this subscriber even for zero-target room.invited. It must
	// remain valid through handoff after consumption while authority is live.
	Current func() bool
	// Release only cleans up the lease and must never restore a spent grant.
	Release func()
}

// NoticeDelivery uses trusted host capabilities for one private nonring event.
type NoticeDelivery struct {
	// Load must lock one committed row for the exact environment, ID and ticket,
	// keeping its snapshot and live revocation fence stable until Release.
	Load func(context.Context, string, string, devices.Ticket) (NoticeLease, error)
	// Offer must atomically revalidate and consume the same grant for the exact
	// projection and subscriber, advance the durable ordered cursor and
	// deduplicate even on ambiguous completion. The host owns cancellation
	// and delivery and must never retry an ambiguous handoff.
	Offer func(context.Context, string, string, devices.Ticket, NoticeProjection) error
}

func nilNoticeContext(ctx context.Context) bool {
	if ctx == nil {
		return true
	}
	v := reflect.ValueOf(ctx)
	switch v.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Ptr, reflect.Slice:
		return v.IsNil()
	}
	return false
}

func validNoticeID(v string) bool {
	return v != "" && len(v) <= 512 && utf8.ValidString(v) &&
		strings.IndexFunc(v, unicode.IsSpace) < 0 && strings.IndexFunc(v, unicode.IsControl) < 0
}

func validNoticeText(v string) bool {
	return validCallText(v) && strings.TrimSpace(v) == v && strings.IndexFunc(v, unicode.IsControl) < 0
}

func (d NoticeDelivery) Deliver(ctx context.Context, env, id string, revision uint64, t devices.Ticket) error {
	if d.Load == nil || d.Offer == nil {
		return c.Unavailable
	}
	if nilNoticeContext(ctx) || !validNoticeID(env) || !validNoticeID(id) ||
		revision == 0 || revision > maxNoticeInteger || !t.Scope.Valid() || t.Session == "" || t.Epoch == 0 {
		return c.Invalid
	}
	if ctx.Err() != nil {
		return c.Unavailable
	}
	l, err := d.Load(ctx, env, id, t)
	if l.Release != nil {
		defer l.Release()
	}
	if ctx.Err() != nil || err != nil || l.Release == nil || l.Current == nil {
		return c.Unavailable
	}
	current := func() bool {
		return ctx.Err() == nil && l.Current() && ctx.Err() == nil
	}
	if !current() {
		return c.Unavailable
	}
	a, n := l.Actor, l.Notice
	if l.Environment != env || l.ID != id || a.Ticket != t || a.At.IsZero() ||
		!a.Registry.Current(t) || a.Registry.State(t.Scope.Device).Block(a.At) != access.Open {
		return c.Denied
	}
	if n.Revision != revision || l.Sequence == 0 || l.Sequence > maxNoticeInteger ||
		!validNoticeText(n.Call) || !validNoticeText(n.Room) {
		return c.Invalid
	}
	if n.Kind == "room.invited" {
		if n.To != (c.Key{}) {
			return c.Denied
		}
	} else if n.To != a.Key() {
		return c.Denied
	}
	switch n.Kind {
	case "call.silenced", "call.ended", "rtc.revoked", "room.removed":
		// These events only invalidate state and may reach a locked device.
	case "call.history", "call.historyRemoved", "call.reconnecting", "call.updated",
		"call.answered", "call.videoRequested", "room.invited", "room.joined",
		"room.changed", "room.requestMic", "room.tracks", "rtc.authorized", "rtc.quality":
		if a.Authorize() != nil {
			return c.Denied
		}
	default:
		return c.Invalid
	}
	b := l.Binding
	switch n.Kind {
	case "rtc.revoked", "room.removed", "room.requestMic":
		if b.Seat == 0 || b.Seat > maxNoticeInteger || b != rtc.Bind(n.Room, n.Call, a, b.Seat) {
			return c.Denied
		}
	default:
		if b != (rtc.Binding{}) {
			return c.Invalid
		}
	}
	if n.Kind == "rtc.revoked" {
		if l.Fence.Binding != b || l.Fence.Through < b.Seat || l.Fence.Through >= maxNoticeInteger {
			return c.Denied
		}
	} else if l.Fence != (rtc.Fence{}) {
		return c.Invalid
	}
	p := NoticeProjection{
		Sequence: l.Sequence, Kind: n.Kind, Call: n.Call, Revision: n.Revision,
		Seat: b.Seat, RevokedThrough: l.Fence.Through,
	}
	if !current() {
		return c.Unavailable
	}
	err = d.Offer(ctx, env, id, t, p)
	if !current() || err != nil {
		return c.Unavailable
	}
	return nil
}
