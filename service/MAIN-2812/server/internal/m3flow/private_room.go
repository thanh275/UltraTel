package m3flow

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"reflect"
	"slices"

	c "ultratel.local/chat/internal/chatcore"
	m "ultratel.local/chat/internal/messages"
	p "ultratel.local/chat/internal/profile"
)

// The canonical membership and pair indexes are protected. A viewer's
// stream is not a complete directory (new and empty rooms have no send).
// Walk the authority keys in lock order under D1 control. Do not open
// messages, profiles or drafts on the basis of a key alone.
func (r *messageRead) roomKeys() ([]string, error) {
	const q = `SELECT r.room_id FROM authority.room r WHERE r.environment=$1 AND
 (r.kind<>'group' OR EXISTS (SELECT FROM d1.groups g WHERE g.id=r.room_id AND g.status='active'))
 ORDER BY r.room_id COLLATE "C" FOR SHARE OF r`
	rows, err := r.tx.QueryContext(r.ctx, q, r.service.rooms.Environment)
	if err != nil {
		return nil, c.Unavailable
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if rows.Scan(&id) != nil || !privateRouteID.MatchString(id) || len(ids) > 0 && ids[len(ids)-1] >= id {
			return nil, c.Stale
		}
		ids = append(ids, id)
	}
	if rows.Close() != nil || rows.Err() != nil || !r.host.active(r.ctx, r.service) {
		return nil, c.Unavailable
	}
	return ids, nil
}

type lockedConversation struct {
	roomState
	items []m.Message
}

type messageCatalog struct {
	directory   p.Directory
	rooms       map[string]lockedConversation
	fingerprint [32]byte
}

func (s messageCatalog) revision() uint64 {
	// sync.GlobalCursor's local comparison uses a safe integer. A durable
	// continuation always compares the entire authenticated fingerprint.
	return max(uint64(1), binary.BigEndian.Uint64(s.fingerprint[:8])&roomLimit)
}

// A group join may enable older history. Never publish across a prior
// personal clear for this exact generation, even if an older group writer
// forgot that floor on re-admission. A stricter join floor is sufficient.
func (r *messageRead) retainedClear(room c.Room) (bool, error) {
	if room.Kind != c.Group {
		return true, nil
	}
	k := r.actor.Key()
	var floor, revision uint64
	const q = `SELECT COALESCE(MAX(through),0), COALESCE(MAX(revision),0)
 FROM authority.room_clear WHERE environment=$1 AND room_id=$2
 AND visibility='self' AND owner_id=$3 AND generation=$4`
	if r.tx.QueryRowContext(r.ctx, q, r.service.rooms.Environment, room.ID, k.ID, k.Generation).Scan(&floor, &revision) != nil {
		return false, c.Unavailable
	}
	return revision <= room.Version && !room.CanSee(k, floor), nil
}

func (r *messageRead) catalog(only string) (messageCatalog, error) {
	var none messageCatalog
	v, a := r.service.rooms, r.actor
	control, err := v.control(r.ctx, r.tx)
	if err != nil {
		return none, err
	}
	ids := []string{only}
	if only == "" {
		ids, err = r.roomKeys()
		if err != nil {
			return none, err
		}
	} else if !privateRouteID.MatchString(only) {
		return none, c.Invalid
	}
	states := make(map[string]lockedConversation)
	members := map[c.Key]bool{a.Key(): true}
	for _, id := range ids {
		stored, err := v.lock(r.ctx, r.tx, id)
		if err != nil {
			return none, err
		}
		if _, ok := stored.room.Seat(a.Key()); !ok {
			if only != "" {
				return none, c.Denied
			}
			continue
		}
		if stored.room.Kind == c.Group {
			if err = v.authorize(r.ctx, r.tx, a.Key(), id); err != nil {
				return none, err
			}
			stored.room = stored.group.value.Room("text", a.At)
			retained, err := r.retainedClear(stored.room)
			if err != nil {
				return none, err
			}
			if !retained {
				if only != "" {
					return none, c.Stale
				}
				continue
			}
		}
		if stored.room.Check(a) != nil || stored.room.ID != id {
			return none, c.Denied
		}
		for key, seat := range stored.room.Members {
			if seat.Active {
				members[key] = true
			}
		}
		states[id] = lockedConversation{roomState: stored}
	}
	d, err := v.liveDirectory(r.ctx, r.tx, members)
	if err != nil {
		return none, err
	}
	if !d.Live(a.Key()) {
		return none, c.Denied
	}
	hash := sha256.New()
	encoder := json.NewEncoder(hash)
	if encoder.Encode([]any{"private-catalog-v1", control, a.Key()}) != nil {
		return none, c.Stale
	}
	for _, key := range orderedRoomKeys(d.People) {
		if encoder.Encode([]any{key, d.People[key].Version}) != nil {
			return none, c.Stale
		}
	}
	for _, id := range ids {
		x, ok := states[id]
		if !ok {
			continue
		}
		if x.room.Kind == c.Direct {
			peer, present := x.room.Peer(a.Key())
			if x.route != nil && x.route.Frozen {
				if present || x.route.Peer != a.Key() {
					return none, c.Denied
				}
			} else if !present || !d.Live(peer) {
				if only != "" {
					return none, c.Denied
				}
				delete(states, id)
				continue
			}
		}
		if encoder.Encode([]any{id, x.room.Kind, x.room.Version, x.head, x.policy, x.room.Members[a.Key()]}) != nil {
			return none, c.Stale
		}
		x.items, err = r.allMessages(x.room, x.head)
		if err != nil {
			return none, err
		}
		for _, item := range x.items {
			if encoder.Encode([]any{item.Seq, item.ID, item.Version}) != nil {
				return none, c.Stale
			}
		}
		states[id] = x
	}
	fresh, err := r.fresh(a)
	if err != nil {
		return none, err
	}
	for _, x := range states {
		if x.room.Check(fresh) != nil || x.room.Kind == c.Group && !reflect.DeepEqual(x.room, x.group.value.Room("text", fresh.At)) {
			return none, c.Stale
		}
	}
	return messageCatalog{d, states, [32]byte(hash.Sum(nil))}, nil
}

// LockPage appends a spare and optional older quote sources. Only the
// ordered prefix advances the scan. Every older row is fetched once as
// an actual candidate, so supplemental quotes never inflate unread counts.
func (r *messageRead) allMessages(room c.Room, head uint64) ([]m.Message, error) {
	out := make([]m.Message, 0)
	var before uint64
	for {
		page, err := r.rows().LockPage(r.actor, room, before, 100)
		if err != nil {
			return nil, err
		}
		if page == nil {
			return nil, c.Unavailable
		}
		for _, msg := range page[:min(len(page), 100)] {
			if msg.Seq == 0 || msg.Seq > head || before != 0 && msg.Seq >= before || msg.Version > roomLimit || msg.Sent.After(r.actor.At) {
				return nil, c.Stale
			}
			if msg.Live(r.actor, room) && !msg.Body.Bound(msg.Author, room.ID, "message") {
				return nil, c.Stale
			}
			r.capTime(msg.Expires)
			before = msg.Seq
			out = append(out, msg)
		}
		if len(page) <= 100 {
			return out, nil
		}
		if err = r.final(); err != nil {
			return nil, err
		}
	}
}

func (s messageCatalog) ordered() []string {
	ids := make([]string, 0, len(s.rooms))
	for id := range s.rooms {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return ids
}
