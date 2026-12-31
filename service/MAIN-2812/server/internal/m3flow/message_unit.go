package m3flow

import (
	"context"
	"database/sql"
	"reflect"

	c "ultratel.local/chat/internal/chatcore"
	m "ultratel.local/chat/internal/messages"
	p "ultratel.local/chat/internal/profile"
	r "ultratel.local/chat/internal/retention"
)

// MessageHost uses the same transaction as MessageRows. CheckChange must
// recheck session, group rights, content class, retention and grants under lock.
// Hosts must maintain A3 authorization through commit. On deletion, SQL cleanup
// owns m2.object_refs, m2.object_grants and m2.object_leases. StageCleanup owns
// other grant state, projections, indexes, notifications, outbox writes and
// invalidations in the same transaction. MessageUnit alone releases charges.
type MessageHost interface {
	Room(c.Actor, string) (c.Room, error)
	MessageDirectory(c.Actor, c.Room) (p.Directory, bool, error)
	CheckChange(c.Actor, m.Message, m.Message, string) error
	StageCleanup(c.Actor, r.Clean) error
}

// MessageUnit is a synchronous lease for one mutation in the caller's transaction.
type MessageUnit struct {
	rows         m.MessageRows
	host         MessageHost
	environment  string
	actor        c.Actor
	room, id, op string
	seq, version uint64
	started      bool
}

func NewMessageUnit(ctx context.Context, tx *sql.Tx, host MessageHost) (*MessageUnit, error) {
	if ctx == nil || ctx.Err() != nil || tx == nil || host == nil {
		return nil, c.Unavailable
	}
	return &MessageUnit{rows: m.MessageRows{Ctx: ctx, Tx: tx}, host: host}, nil
}

func messageHostError(err error) error {
	switch err {
	case nil, c.Invalid, c.Denied, c.Stale, c.Unavailable:
		return err
	default:
		return c.Unavailable
	}
}

func (u *MessageUnit) access(a c.Actor, roomID string) (c.Room, p.Directory, bool, error) {
	if a.Authorize() != nil {
		return c.Room{}, p.Directory{}, false, c.Denied
	}
	room, err := u.host.Room(a, roomID)
	if err != nil {
		return c.Room{}, p.Directory{}, false, messageHostError(err)
	}
	if room.ID != roomID || room.Check(a) != nil {
		return c.Room{}, p.Directory{}, false, c.Denied
	}
	d, preview, err := u.host.MessageDirectory(a, room)
	if err != nil {
		return c.Room{}, p.Directory{}, false, messageHostError(err)
	}
	if !d.Live(a.Key()) {
		return c.Room{}, p.Directory{}, false, c.Denied
	}
	return room, d, preview, nil
}

func (u *MessageUnit) read(a c.Actor, roomID, id, op string) (m.Message, p.Directory, c.Room, bool, error) {
	if u == nil || u.host == nil {
		return m.Message{}, p.Directory{}, c.Room{}, false, c.Unavailable
	}
	if u.started {
		return m.Message{}, p.Directory{}, c.Room{}, false, c.Stale
	}
	u.started = true
	if roomID == "" || id == "" {
		return m.Message{}, p.Directory{}, c.Room{}, false, c.Invalid
	}
	room, d, preview, err := u.access(a, roomID)
	if err != nil {
		return m.Message{}, p.Directory{}, c.Room{}, false, err
	}
	if preview && op == "remove" {
		return m.Message{}, p.Directory{}, c.Room{}, false, c.Denied
	}
	item, err := u.rows.Load(roomID, id)
	if err != nil {
		return m.Message{}, p.Directory{}, c.Room{}, false, err
	}
	if !item.Live(a, room) {
		return m.Message{}, p.Directory{}, c.Room{}, false, c.Denied
	}
	if !preview {
		u.actor, u.room, u.id, u.op = a, roomID, id, op
		u.seq, u.version = item.Seq, item.Version
	}
	return item, d, room, preview, nil
}

func (u *MessageUnit) Message(a c.Actor, roomID, id string) (m.Message, p.Directory, bool, error) {
	item, d, _, preview, err := u.read(a, roomID, id, "message")
	return item, d, preview, err
}

func (u *MessageUnit) ResolveRemoval(a c.Actor, roomID, id string) (p.Directory, c.Room, m.Message, string, error) {
	item, d, room, _, err := u.read(a, roomID, id, "remove")
	if err != nil {
		return p.Directory{}, c.Room{}, m.Message{}, "", err
	}
	event, err := c.NewEventID()
	if err != nil {
		u.op = ""
		return p.Directory{}, c.Room{}, m.Message{}, "", err
	}
	return d, room, item, event, nil
}

func (u *MessageUnit) checkRemoval(a c.Actor) error {
	if u.environment == "" || nilObjectDependency(u.rows.Ctx) || u.rows.Ctx.Err() != nil || u.rows.Tx == nil {
		return c.Unavailable
	}
	if a.Ticket.Session == "" || a.Ticket.Epoch == 0 || a.Authorize() != nil {
		return c.Denied
	}
	return nil
}

func (u *MessageUnit) write(a c.Actor, expected uint64, next m.Message, op string, clean *r.Clean) error {
	if u == nil || u.host == nil {
		return c.Unavailable
	}
	lease := u.op
	u.op = ""
	if lease == "" || (lease == "remove") != (clean != nil) || a.Ticket != u.actor.Ticket || a.Authorize() != nil {
		return c.Denied
	}
	if next.Room != u.room || next.ID != u.id || next.Seq != u.seq || expected != u.version || next.Version != expected+1 {
		return c.Stale
	}
	if next.Expired || clean == nil && next.Removed {
		return c.Denied
	}
	a = u.actor
	if clean != nil {
		if err := u.checkRemoval(a); err != nil {
			return err
		}
	}
	room, _, preview, err := u.access(a, u.room)
	if err != nil {
		return err
	}
	if preview {
		return c.Denied
	}
	old, err := u.rows.Load(u.room, u.id)
	if err != nil {
		return err
	}
	if old.Version != expected || old.Seq != u.seq {
		return c.Stale
	}
	if !old.Live(a, room) {
		return c.Denied
	}
	if clean != nil {
		value, plan, err := r.ExpireContent(a, room, old, expected, clean.Marker.Scope)
		if err != nil {
			return err
		}
		if !reflect.DeepEqual(next, value) || !reflect.DeepEqual(*clean, plan) {
			return c.Invalid
		}
		if old.Media.Grant != clean.Reference || clean.Marker.Reason != "manual" {
			return c.Invalid
		}
		clean = &plan
		if err := u.checkRemoval(a); err != nil {
			return err
		}
	} else if !next.Live(a, room) {
		return c.Denied
	}
	if err := u.host.CheckChange(a, old, next, op); err != nil {
		return messageHostError(err)
	}
	if clean != nil {
		if err := u.checkRemoval(a); err != nil {
			return err
		}
	}
	if err := u.rows.Store(expected, next); err != nil {
		return err
	}
	if clean != nil {
		if err := u.checkRemoval(a); err != nil {
			return err
		}
		if err := u.host.StageCleanup(a, *clean); err != nil {
			return messageHostError(err)
		}
		if err := u.checkRemoval(a); err != nil {
			return err
		}
		if err := releaseCharges(u.rows.Ctx, u.rows.Tx, u.environment, &a, *clean); err != nil {
			return messageHostError(err)
		}
		return u.checkRemoval(a)
	}
	return nil
}

func (u *MessageUnit) WriteReceipt(a c.Actor, next m.Message) error {
	if u == nil {
		return c.Unavailable
	}
	return u.write(a, u.version, next, "receipt", nil)
}

func (u *MessageUnit) WriteMessageChange(a c.Actor, expected uint64, next m.Message) error {
	return u.write(a, expected, next, "change", nil)
}

func (u *MessageUnit) StoreRemoval(next m.Message, clean r.Clean) error {
	if u == nil {
		return c.Unavailable
	}
	return u.write(u.actor, u.version, next, "remove", &clean)
}
