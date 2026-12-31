package m3flow

import (
	"database/sql"

	c "ultratel.local/chat/internal/chatcore"
	flow "ultratel.local/chat/internal/chatflow"
	i "ultratel.local/chat/internal/inbox"
	sy "ultratel.local/chat/internal/sync"
)

// A dropped conversation reappears only after a newly visible message.
// A receipt for an earlier membership cannot suppress a later generation.
func (r *messageRead) dropped(x lockedConversation) (uint64, bool, error) {
	k := r.actor.Key()
	var floor uint64
	var drop bool
	// The history floor and the presence of a drop are independent.
	// A subsequent plain clear may advance the actor's floor but cannot
	// reinsert the row. Project requires a newer visible item for that.
	const q = `SELECT max(w.through),bool_or(w.drop_row) FROM authority.room_clear w JOIN m2.changes ch
 ON ch.source_event=w.event_id AND ch.owner_id=$3 AND ch.generation=$4
 WHERE w.environment=$1 AND w.room_id=$2 AND w.revision<=$5 AND ch.kind='conversation.cleared'
 AND ch.subject=w.room_id AND ch.room=w.room_id AND ch.revision=w.revision
 GROUP BY w.environment,w.room_id`
	err := r.tx.QueryRowContext(r.ctx, q, r.service.rooms.Environment, x.room.ID, k.ID, k.Generation, x.room.Version).Scan(&floor, &drop)
	if err == sql.ErrNoRows {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, c.Unavailable
	}
	if x.room.CanSee(k, floor) {
		return 0, false, c.Stale
	}
	return floor, drop, nil
}

func (r *messageRead) inboxStates(only string) (messageCatalog, []flow.RowState, error) {
	var none messageCatalog
	s, err := r.catalog(only)
	if err != nil {
		return none, nil, err
	}
	out := make([]flow.RowState, 0, len(s.rooms)+1)
	a := r.actor
	for _, id := range s.ordered() {
		x := s.rooms[id]
		title, avatar, err := r.display(x)
		if err != nil {
			return none, nil, err
		}
		through, drop, err := r.dropped(x)
		if err != nil {
			return none, nil, err
		}
		src := i.Source{Room: x.room, Restart: x.route, Title: title, Avatar: avatar, PolicyRevision: x.policy.Version, Dropped: drop}
		state := flow.RowState{Source: src, Messages: x.items, DroppedThrough: through}
		// The session can see its current draft only while text is permitted.
		mayDraft := x.room.Members[a.Key()].MaySend
		if peer, ok := x.room.Peer(a.Key()); ok && s.directory.Blocked(a.Key(), peer) {
			mayDraft = false
		}
		if mayDraft {
			state.Draft, err = (sy.DraftRows{Ctx: r.ctx, Tx: r.tx}).Draft(a, id)
			if err != nil {
				return none, nil, err
			}
			if state.Draft.Revision > roomLimit || state.Draft.Text.Version > roomLimit {
				return none, nil, c.Stale
			}
		}
		out = append(out, state)
	}
	if only == "" {
		official, err := r.officialSeat()
		if err != nil {
			return none, nil, err
		}
		if official.ID == "" {
			return s, out, nil
		}
		if _, collision := s.rooms[official.ID]; collision {
			return none, nil, c.Stale
		}
		flags := i.Flags{Viewer: a.Key(), Room: official.ID, Revision: official.Version}
		out = append(out, flow.RowState{Source: i.Source{Room: official, Title: "UltraTel", Flags: flags}})
	}
	return s, out, nil
}

// Consuming one row must not scan all other conversations. Use the
// same authoritative room checks and mute projection as the list.
func (r *messageRead) oneInbox(p messagePermit) (inboxImage, error) {
	if p.View.Kind != c.Official {
		return r.inboxImage(p.Room)
	}
	room, err := r.officialSeat()
	if err != nil || room.ID == "" || room.ID != p.Room {
		return inboxImage{}, c.Denied
	}
	k := r.actor.Key()
	d, err := r.service.rooms.liveDirectory(r.ctx, r.tx, map[c.Key]bool{k: true})
	if err != nil || !d.Live(k) {
		return inboxImage{}, c.Denied
	}
	flags := i.Flags{Viewer: k, Room: room.ID, Revision: room.Version}
	states, err := r.service.BindInbox(r.ctx, r.tx, r.actor, []flow.RowState{{Source: i.Source{Room: room, Title: "UltraTel", Flags: flags}}})
	if err != nil {
		return inboxImage{}, err
	}
	if len(states) != 1 || states[0].Source.Room.ID != room.ID {
		return inboxImage{}, c.Stale
	}
	r.muteWindow(states[0])
	return inboxImage{messageCatalog: messageCatalog{directory: d}, states: states}, nil
}

// Projection derives mute state directly from the bound preferences.
// In particular the official source has no persisted per-room flags.
func (r *messageRead) muteWindow(row flow.RowState) {
	mute := row.Preferences.ByRoom[row.Source.Room.ID]
	if mute.Active(r.actor.At) {
		r.capTime(mute.Until)
	}
}

type inboxImage struct {
	messageCatalog
	states   []flow.RowState
	snapshot [32]byte
}

func (r *messageRead) inboxImage(only string) (inboxImage, error) {
	var none inboxImage
	catalog, states, err := r.inboxStates(only)
	if err != nil {
		return none, err
	}
	states, err = r.service.BindInbox(r.ctx, r.tx, r.actor, states)
	if err != nil {
		return none, err
	}
	fields := []any{"inbox-snapshot-v1", catalog.fingerprint}
	for _, x := range states {
		s := x.Source
		r.muteWindow(x)
		fields = append(fields, []any{s.Room.ID, s.Room.Version, s.Title, s.Avatar, s.Flags, x.Preferences.Revision, x.Draft, s.Dropped, x.DroppedThrough})
	}
	hash, err := messageDigest(fields)
	if err != nil {
		return none, err
	}
	return inboxImage{catalog, states, hash}, nil
}
