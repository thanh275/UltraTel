package inbox

import (
	"context"
	"database/sql"
	"time"

	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
	"ultratel.local/chat/internal/groups"
	"ultratel.local/chat/internal/m3flow"
	d "ultratel.local/chat/m5delivery"
)

// RoomAuthority uses the canonical room rows and D1/A3 on the restricted
// connection. It owns no cached view and never joins separate transactions.
type RoomAuthority struct{ Rows m3flow.RoomRows }

var _ RoomSource = RoomAuthority{}

func (v RoomAuthority) LockRoom(ctx context.Context, tx *sql.Tx, k c.Key, id string) (c.Room, groups.Group, error) {
	if !v.Rows.Configured() || missingReceiver(ctx) || ctx.Err() != nil || tx == nil || !token.MatchString(k.ID) || !token.MatchString(id) {
		return c.Room{}, groups.Group{}, c.Denied
	}
	room, group, err := v.Rows.LockRoom(ctx, tx, k, id)
	if err != nil {
		return c.Room{}, groups.Group{}, err
	}
	if room.ID != id || room.Version == 0 || room.Kind == c.Group && (group.ID != id || group.Version != room.Version) || room.Kind != c.Group && group.ID != "" {
		return c.Room{}, groups.Group{}, c.Stale
	}
	if _, ok := room.Seat(k); !ok {
		return c.Room{}, groups.Group{}, c.Denied
	}
	return room, group, nil
}

// Current is a fresh handoff gate only. The caller must still consume the
// independently authorized object permit or call grant exactly once.
func (v RoomAuthority) Current(ctx context.Context, t devices.Ticket, k RoomKey) bool {
	if missingReceiver(ctx) || ctx.Err() != nil || !v.Rows.Configured() {
		return false
	}
	deadline, ok := ctx.Deadline()
	if !ok || !deadline.After(time.Now()) {
		return false
	}
	db := RoomDB{Primary: v.Rows.DB, Environment: v.Rows.Environment}
	tx, err := db.Primary.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return false
	}
	defer tx.Rollback()
	w, err := db.lockView(ctx, tx, t, k, v)
	if err != nil {
		return false
	}
	current, err := v.Rows.Current(ctx, tx, t)
	if err != nil || current.Ticket != t || current.At.IsZero() || current.At.Before(w.view.Actor.At) || current.Key() != w.view.Actor.Key() || current.Authorize() != nil || ctx.Err() != nil {
		return false
	}
	w.view.Actor = current
	if k.Kind == c.Group {
		w.view.Room = w.group.Room("", current.At)
	}
	if d.CheckRoom(ctx, tx, w.service, w.view) != nil || ctx.Err() != nil {
		return false
	}
	return tx.Commit() == nil && ctx.Err() == nil && deadline.After(time.Now())
}
