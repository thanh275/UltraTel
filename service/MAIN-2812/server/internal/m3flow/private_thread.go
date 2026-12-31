package m3flow

import (
	"context"
	"database/sql"

	c "ultratel.local/chat/internal/chatcore"
	m "ultratel.local/chat/internal/messages"
	p "ultratel.local/chat/internal/profile"
)

// A group profile may reference a description or a rename. Only an
// authenticated, committed avatar operation can supply the avatar field.
// Its original write lease is spent and is never reissued here.
func (r *messageRead) display(x lockedConversation) (string, string, error) {
	if x.room.Kind == c.Saved {
		return "saved", "", nil
	}
	if x.room.Kind != c.Group {
		return "", "", nil
	}
	var ref, hash string
	var seq uint64
	const q = `SELECT l.ref,m.binding,h.seq FROM authority.group_action h
 JOIN m2.operations o ON o.event_id=h.event_id AND o.resource=h.room_id AND o.revision=h.revision
 JOIN authority.group_material m ON m.environment=h.environment AND m.binding=o.binding
 JOIN m2.reference_leases l ON l.ref=m.ref AND l.room=h.room_id AND l.owner_id=o.owner_id AND l.generation=o.generation
 WHERE h.environment=$1 AND h.room_id=$2 AND h.revision<=$3
 AND l.purpose='group_avatar' AND l.revoked AND o.kind='groupAction'
 ORDER BY h.revision DESC LIMIT 1 FOR SHARE OF h,o,m,l`
	err := r.tx.QueryRowContext(r.ctx, q, r.service.rooms.Environment, x.room.ID, x.room.Version).Scan(&ref, &hash, &seq)
	if err == sql.ErrNoRows {
		return x.group.label, "", nil
	}
	if err != nil {
		return "", "", c.Unavailable
	}
	action, err := r.service.rooms.action(r.ctx, r.tx, x.room.ID, seq)
	if err != nil || action.Command.ContentBinding != hash || action.Command.Kind != "groupAction" ||
		action.Status != "changed" || !safeToken(ref) || seq > x.head {
		return "", "", c.Stale
	}
	return x.group.label, ref, nil
}

func (r *messageRead) officialSeat() (c.Room, error) {
	k := r.actor.Key()
	var x c.Room
	var seat c.Seat
	const q = `SELECT room_id,revision,active,history_floor,cleared,cutover FROM authority.official
 WHERE environment=$1 AND account_id=$2 AND generation=$3 FOR SHARE`
	err := r.tx.QueryRowContext(r.ctx, q, r.service.rooms.Environment, k.ID, k.Generation).Scan(&x.ID, &x.Version, &seat.Active, &seat.HistoryFloor, &seat.ClearedThrough, &seat.Cutover)
	if err == sql.ErrNoRows || err == nil && !seat.Active {
		return c.Room{}, nil
	}
	if err != nil {
		return c.Room{}, c.Unavailable
	}
	if !privateRouteID.MatchString(x.ID) || x.Version == 0 || x.Version > roomLimit {
		return c.Room{}, c.Denied
	}
	x.Kind = c.Official
	x.Members = map[c.Key]c.Seat{k: seat}
	return x, x.Check(r.actor)
}

func (v *PrivateMessages) thread(ctx context.Context, tx *sql.Tx, a c.Actor, id string) (p.Directory, c.Room, string, string, []m.Message, error) {
	fail := func(err error) (p.Directory, c.Room, string, string, []m.Message, error) {
		return p.Directory{}, c.Room{}, "", "", nil, err
	}
	r, err := v.reader(ctx, tx, a)
	if err != nil {
		return fail(err)
	}
	if !privateRouteID.MatchString(id) {
		return fail(c.Invalid)
	}
	official, err := r.officialSeat()
	if err != nil {
		return fail(err)
	}
	if official.ID == id {
		d, err := r.service.rooms.liveDirectory(ctx, tx, map[c.Key]bool{a.Key(): true})
		if err != nil || !d.Live(a.Key()) {
			return fail(c.Denied)
		}
		if err = r.final(); err != nil {
			return fail(err)
		}
		// Header only. A nil history slice makes readThread reject a content request.
		return d, official, "UltraTel", "", nil, nil
	}
	s, err := r.catalog(id)
	if err != nil {
		return fail(err)
	}
	x := s.rooms[id]
	title, avatar, err := r.display(x)
	if err != nil {
		return fail(err)
	}
	if err = r.final(); err != nil {
		return fail(err)
	}
	return s.directory, x.room, title, avatar, x.items, nil
}

func (s messageCatalog) history() (map[string]c.Room, map[string][]m.Message) {
	rooms := make(map[string]c.Room, len(s.rooms))
	items := make(map[string][]m.Message, len(s.rooms))
	for id, x := range s.rooms {
		rooms[id], items[id] = x.room, x.items
	}
	return rooms, items
}

func (v *PrivateMessages) searchCatalog(ctx context.Context, tx *sql.Tx, a c.Actor) (p.Directory, uint64, map[string]c.Room, map[string][]m.Message, error) {
	r, err := v.reader(ctx, tx, a)
	if err != nil {
		return p.Directory{}, 0, nil, nil, err
	}
	s, err := r.catalog("")
	if err == nil {
		err = r.final()
	}
	if err != nil {
		return p.Directory{}, 0, nil, nil, err
	}
	rooms, items := s.history()
	return s.directory, s.revision(), rooms, items, nil
}
