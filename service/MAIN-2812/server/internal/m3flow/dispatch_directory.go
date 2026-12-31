package m3flow

import (
	"context"
	"database/sql"
	"maps"

	"ultratel.local/chat/internal/access"
	c "ultratel.local/chat/internal/chatcore"
	p "ultratel.local/chat/internal/profile"
)

// CheckDispatchDirectory checks the restricted call view against the actual
// room and protected directory in the caller's serializable transaction.
// Contact publication can change the sealed row without a profile version
// bump. Compare the published permission fields, not just their revision.
func (v *SQLBase) CheckDispatchDirectory(ctx context.Context, tx *sql.Tx, a c.Actor, projected p.Directory, room c.Room) error {
	if !v.active(ctx) || tx == nil || v.rooms.Environment != "staging" || !a.Registry.Current(a.Ticket) ||
		a.Registry.State(a.Ticket.Scope.Device).Block(a.At) != access.Open || !projected.Live(a.Key()) ||
		len(projected.People) > 24 || room.ID == "" || room.Version == 0 || room.Kind != c.Group && room.Kind != c.Direct {
		return c.Denied
	}
	locked, group, err := v.rooms.LockRoom(ctx, tx, a.Key(), room.ID)
	if err != nil {
		return err
	}
	if locked.Kind == c.Group {
		// Compare call permission, membership, roles and history boundaries
		// at the same instant as the projected group, including cleared rows.
		locked = group.Room("call", a.At)
	}
	if room.ID != locked.ID || room.Kind != locked.Kind || room.Version != locked.Version ||
		!maps.Equal(room.Members, locked.Members) {
		return c.Stale
	}
	if room.Kind == c.Direct {
		peer, ok := locked.Peer(a.Key())
		if !ok || !projected.Live(peer) {
			return c.Denied
		}
	}
	for _, k := range orderedRoomKeys(projected.People) {
		old := projected.People[k]
		current, live, err := v.rooms.Directory.Current(ctx, tx, k)
		if err != nil {
			return err
		}
		if !live || !old.Active || !current.Active || old.Key != k || current.Key != k || old.Version == 0 ||
			current.Version != old.Version || current.Name != old.Name || !maps.Equal(current.Contacts, old.Contacts) ||
			!maps.Equal(current.Blocks, old.Blocks) {
			return c.Stale
		}
		x, have := current.Rules[p.Call]
		y, want := old.Rules[p.Call]
		if have != want || x.Audience != y.Audience || !maps.Equal(x.Allow, y.Allow) || !maps.Equal(x.Deny, y.Deny) {
			return c.Stale
		}
	}
	if !v.active(ctx) || ctx.Err() != nil {
		return c.Unavailable
	}
	return nil
}
