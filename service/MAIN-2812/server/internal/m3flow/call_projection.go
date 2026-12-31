package m3flow

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"time"

	c "ultratel.local/chat/internal/chatcore"
	g "ultratel.local/chat/internal/groups"
	p "ultratel.local/chat/internal/profile"
)

// CallProjection borrows the installed base's codecs and lifetime. Every
// lookup uses the caller's transaction, including the restricted RTC pool.
// No writable room source, registration fields or epoch packages escape.
type CallProjection struct{ base *SQLBase }

func (v *SQLBase) CallProjection(ctx context.Context, db *sql.DB, env string) (*CallProjection, error) {
	if !v.active(ctx) || db == nil || v.rooms.DB != db || env != "staging" ||
		env != v.rooms.Environment || !v.rooms.Configured() {
		return nil, c.Unavailable
	}
	return &CallProjection{base: v}, nil
}

func (v *CallProjection) Live(ctx context.Context) bool {
	return v != nil && v.base.active(ctx)
}

func (v *CallProjection) Matches(base *SQLBase) bool {
	return v != nil && base != nil && v.base == base
}

// Person always reads the protected row. Its CAS can change for contacts
// even if the public profile version has stayed the same.
func (v *CallProjection) Person(ctx context.Context, tx *sql.Tx, k c.Key) (p.Person, error) {
	if !v.Live(ctx) || tx == nil || !roomKeyValid(k) {
		return p.Person{}, c.Denied
	}
	x, live, err := v.base.rooms.Directory.Current(ctx, tx, k)
	if err != nil {
		return p.Person{}, err
	}
	if !v.Live(ctx) {
		return p.Person{}, c.Unavailable
	}
	if !live || x.Key != k || x.Version == 0 {
		return p.Person{}, c.Denied
	}
	// Only an authenticated subject may reach the control-only inactive
	// path. A missing projection or a failed opener never supplies a key.
	if !x.Active {
		return p.Person{Key: k}, c.Denied
	}
	out := p.Person{Key: k, Version: x.Version, Active: true, Name: x.Name, Blocks: x.Blocks, Contacts: x.Contacts}
	if rule, ok := x.Rules[p.Call]; ok {
		out.Rules = map[p.Field]p.Rule{p.Call: rule}
	}
	return out, nil
}

// A caller needs a current member seat and the exact D1 and sealed room
// heads. Group message permissions differ from the call permission.
func (v *CallProjection) LockRoom(ctx context.Context, tx *sql.Tx, k c.Key, id string) (c.Room, g.Group, error) {
	if !v.Live(ctx) || tx == nil {
		return c.Room{}, g.Group{}, c.Denied
	}
	room, group, err := v.base.rooms.LockRoom(ctx, tx, k, id)
	if err != nil {
		return c.Room{}, g.Group{}, err
	}
	switch room.Kind {
	case c.Direct:
		if _, ok := room.Peer(k); !ok {
			return c.Room{}, g.Group{}, c.Denied
		}
	case c.Group:
		group.Pending = nil
		room = group.Room("call", time.Now().UTC())
	default:
		return c.Room{}, g.Group{}, c.Denied
	}
	if _, ok := room.Seat(k); !ok || room.ID != id || !v.Live(ctx) {
		return c.Room{}, g.Group{}, c.Denied
	}
	return room, group, nil
}

// ControlRoom is only for the authenticated supervisor. A removed member
// must still be revocable. No membership result here grants admission.
func (v *CallProjection) ControlRoom(ctx context.Context, tx *sql.Tx, id string, group bool) (c.Room, g.Group, error) {
	if !v.Live(ctx) || tx == nil {
		return c.Room{}, g.Group{}, c.Denied
	}
	s, err := v.base.rooms.lock(ctx, tx, id)
	if err == c.Denied && group {
		closed, e := v.inactiveGroup(ctx, tx, id)
		if e != nil || !v.Live(ctx) {
			return c.Room{}, g.Group{}, c.Unavailable
		}
		return c.Room{}, closed, nil
	}
	if err != nil {
		return c.Room{}, g.Group{}, err
	}
	if !v.Live(ctx) || s.room.ID != id {
		return c.Room{}, g.Group{}, c.Stale
	}
	if group && s.room.Kind == c.Group {
		value := s.group.value
		value.Pending = nil
		return c.Room{}, value, nil
	}
	if !group && s.room.Kind == c.Direct {
		return s.room, g.Group{}, nil
	}
	return c.Room{}, g.Group{}, c.Stale
}

// Normal room reads reject both a locked group and a disbanded group.
// A denial alone is never a revocation proof. Authenticate the sealed
// terminal row plus absent D1 metadata, or the exact current D1 lock.
func (v *CallProjection) inactiveGroup(ctx context.Context, tx *sql.Tx, id string) (g.Group, error) {
	rows := v.base.rooms
	s := roomState{room: c.Room{ID: id, Kind: c.Group}}
	var sealed []byte
	const q = `SELECT revision,head,sealed FROM authority.room WHERE environment=$1 AND room_id=$2
 AND kind='group' AND pair_index IS NULL FOR SHARE`
	if tx.QueryRowContext(ctx, q, rows.Environment, id).Scan(&s.room.Version, &s.head, &sealed) != nil ||
		s.room.Version == 0 || s.room.Version > roomLimit || s.head > roomLimit || len(sealed) == 0 || len(sealed) > (4<<20)+32 {
		return g.Group{}, c.Unavailable
	}
	raw, err := rows.OpenGroup(ctx, rows.aad(s), sealed)
	defer clear(raw)
	var x groupPayload
	if err != nil || len(raw) == 0 || len(raw) > 4<<20 || json.Unmarshal(raw, &x) != nil {
		return g.Group{}, c.Stale
	}
	defer clear(x.Value)
	value, err := g.DecodeRecord(x.Value)
	if err != nil {
		return g.Group{}, c.Stale
	}
	s.group = groupState{value: value, label: x.Label, packages: x.Packages}
	canonical, err := groupBytes(s)
	defer clear(canonical)
	if err != nil || !bytes.Equal(raw, canonical) || !v.Live(ctx) {
		return g.Group{}, c.Stale
	}
	var status, owner, label string
	var members int
	var revision uint64
	err = tx.QueryRowContext(ctx, `SELECT status,owner_id,label,members,version FROM d1.groups WHERE id=$1 FOR SHARE`, id).Scan(&status, &owner, &label, &members, &revision)
	if value.Closed {
		if err != sql.ErrNoRows {
			return g.Group{}, c.Stale
		}
	} else if err != nil || status != "locked" || revision == 0 || owner != groupOwner(value).ID || members != len(value.Members) || label != x.Label {
		return g.Group{}, c.Stale
	}
	return g.Group{ID: id, Version: value.Version, Closed: true}, nil
}
