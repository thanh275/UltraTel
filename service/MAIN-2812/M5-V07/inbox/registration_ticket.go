package inbox

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"reflect"
	"regexp"
	"time"
	r "ultratel.local/chat/internal/retention"

	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/m3flow"
	"ultratel.local/chat/internal/restart"
)

// Pair indexes are keyed, never clear member selectors. Under the existing
// exclusive D1 lock enumerate every durable peer generation in pages, count
// matching rows independently, then open only this subject's direct rooms.
// The old principal is retained even after retirement. A room already frozen
// for the surviving old account has no second active seat to rebind.
var registrationIndex = regexp.MustCompile(`^[0-9a-f]{64}$`)

type registrationRooms struct {
	rooms m3flow.RoomRows
	grant registrationGrant
	owner c.Key
	live  func(context.Context) bool
}

type registrationRoom struct {
	id, pair      string
	version, head uint64
	peer          c.Key
}
type registrationSeat struct {
	Key  c.Key
	Seat c.Seat
}
type registrationRoute struct {
	Peer, Next           c.Key
	Name, Avatar, Notice string
	Seq                  uint64
	Frozen               bool
}
type registrationSeats struct {
	Seats []registrationSeat
	Route *registrationRoute
}

func registrationRoomAAD(env, id string, n uint64, pair string) []byte {
	raw, _ := json.Marshal([]any{"authority.room.v1", env, id, c.Direct, n, pair})
	return raw
}
func registrationKeys(a, b c.Key) (c.Key, c.Key) {
	if a.ID > b.ID {
		return b, a
	}
	return a, b
}
func frozenSeats(route restart.Route, old c.Key) registrationSeats {
	a, b := registrationKeys(old, route.Peer)
	return registrationSeats{Seats: []registrationSeat{{a, route.Room.Members[a]}, {b, route.Room.Members[b]}},
		Route: &registrationRoute{Peer: route.Peer, Name: route.Name, Seq: route.Seq, Frozen: true}}
}

func (t registrationRooms) roomBatch(ctx context.Context, tx *sql.Tx, old c.Key, after c.Key) ([]registrationRoom, int, c.Key, error) {
	env := t.grant.key.Environment
	rows, err := tx.QueryContext(ctx, `SELECT account_id,generation FROM authority.principal
 WHERE environment=$1 AND account_id<>$2 AND (account_id,generation)>($3,$4)
 ORDER BY account_id,generation LIMIT 128`, env, old.ID, after.ID, after.Generation)
	if err != nil {
		return nil, 0, after, c.Unavailable
	}
	var peers []c.Key
	for rows.Next() {
		var k c.Key
		if rows.Scan(&k.ID, &k.Generation) != nil || !k.Valid() || !token.MatchString(k.ID) {
			rows.Close()
			return nil, 0, after, c.Stale
		}
		peers = append(peers, k)
	}
	if rows.Close() != nil || rows.Err() != nil || !t.live(ctx) {
		return nil, 0, after, c.Unavailable
	}
	if len(peers) == 0 {
		return nil, 0, after, nil
	}
	tags := make([]string, 0, len(peers))
	byTag := make(map[string]c.Key, len(peers))
	for _, k := range peers {
		a, b := registrationKeys(old, k)
		tag, err := t.rooms.PairIndex(ctx, c.Direct, a, b)
		if err != nil || !registrationIndex.MatchString(tag) || byTag[tag].ID != "" || !t.live(ctx) {
			return nil, 0, after, c.Denied
		}
		tags = append(tags, tag)
		byTag[tag] = k
	}
	encoded, err := json.Marshal(tags)
	if err != nil {
		return nil, 0, after, c.Unavailable
	}
	const match = ` FROM authority.room WHERE environment=$1 AND kind='direct'
 AND pair_index IN (SELECT jsonb_array_elements_text($2::jsonb))`
	var count int
	if tx.QueryRowContext(ctx, `SELECT count(*)`+match, env, string(encoded)).Scan(&count) != nil {
		return nil, 0, after, c.Unavailable
	}
	locked, err := tx.QueryContext(ctx, `SELECT room_id,revision,head,pair_index`+match+` ORDER BY room_id FOR UPDATE`, env, string(encoded))
	if err != nil {
		return nil, 0, after, c.Unavailable
	}
	var batch []registrationRoom
	for locked.Next() {
		var m registrationRoom
		if locked.Scan(&m.id, &m.version, &m.head, &m.pair) != nil || !token.MatchString(m.id) ||
			m.version == 0 || m.version > 9007199254740991 || m.head > 9007199254740991 || !byTag[m.pair].Valid() {
			locked.Close()
			return nil, 0, after, c.Stale
		}
		m.peer = byTag[m.pair]
		batch = append(batch, m)
	}
	if locked.Close() != nil || locked.Err() != nil || count != len(batch) || !t.live(ctx) {
		return nil, 0, after, c.Unavailable
	}
	return batch, count, peers[len(peers)-1], nil
}

func (t registrationRooms) alreadyFrozen(ctx context.Context, tx *sql.Tx, m registrationRoom, old c.Key) (bool, error) {
	var sealed []byte
	policy := r.Policy{Room: m.id}
	if tx.QueryRowContext(ctx, `SELECT sealed,policy_version,policy_unit,policy_amount,effective_after FROM authority.room WHERE environment=$1 AND room_id=$2
 AND revision=$3 AND pair_index=$4 AND head=$5 AND kind='direct'
 AND NOT EXISTS(SELECT FROM m2.message_rows m WHERE m.room=$2 AND m.seq>$5) FOR UPDATE`, t.rooms.Environment, m.id, m.version, m.pair, m.head).Scan(&sealed, &policy.Version, &policy.Value.Unit, &policy.Value.Amount, &policy.EffectiveAfter) != nil ||
		policy.Version == 0 || policy.Version > 9007199254740991 || policy.EffectiveAfter > m.head ||
		len(sealed) == 0 || len(sealed) > (4<<20)+32 {
		return false, c.Stale
	}
	if _, err := policy.Value.End(time.Now().UTC()); err != nil || ctx.Err() != nil {
		return false, c.Stale
	}
	raw, err := t.rooms.Open(ctx, registrationRoomAAD(t.grant.key.Environment, m.id, m.version, m.pair), sealed)
	defer clear(raw)
	var x registrationSeats
	if err != nil || len(raw) == 0 || len(raw) > 4<<20 || json.Unmarshal(raw, &x) != nil || len(x.Seats) != 2 {
		return false, c.Stale
	}
	if x.Route == nil || !x.Route.Frozen {
		return false, nil
	}
	a, b := registrationKeys(old, m.peer)
	if x.Seats[0].Key != a || x.Seats[1].Key != b || x.Route.Peer != old || x.Route.Seq == 0 || x.Route.Seq > m.head {
		return false, c.Stale
	}
	seats := map[c.Key]c.Seat{a: x.Seats[0].Seat, b: x.Seats[1].Seat}
	s := seats[old]
	if !s.Active || s.MaySend || s.Role != "" || s.Cutover >= x.Route.Seq || s.ClearedThrough > m.head ||
		s.HistoryFloor > m.head+1 || seats[m.peer] != (c.Seat{}) {
		return false, c.Stale
	}
	want := restart.Route{Room: c.Room{Members: seats}, Peer: old, Name: "Tài khoản đã xóa", Seq: x.Route.Seq, Frozen: true}
	check, err := json.Marshal(frozenSeats(want, m.peer))
	defer clear(check)
	if err != nil || !bytes.Equal(check, raw) {
		return false, c.Stale
	}
	return true, nil
}

func (t registrationRooms) lockDirect(ctx context.Context, tx *sql.Tx, g registrationGrant, old c.Key) ([]restart.Prior, int, bool, uint64, error) {
	if g != t.grant || tx == nil || t.live == nil || !t.live(ctx) || !old.Valid() || old != t.owner {
		return nil, 0, false, 0, c.Denied
	}
	var cursor c.Key
	var all []restart.Prior
	total, cut := 0, uint64(1)
	for {
		batch, count, next, err := t.roomBatch(ctx, tx, old, cursor)
		if err != nil {
			return nil, 0, false, 0, err
		}
		if next == cursor {
			break
		}
		cursor = next
		total += count
		for _, m := range batch {
			frozen, err := t.alreadyFrozen(ctx, tx, m, old)
			if err != nil {
				return nil, 0, false, 0, err
			}
			if frozen {
				total--
				continue
			}
			room, ok, err := t.rooms.LockDirect(ctx, tx, old, m.peer)
			if err != nil || !ok || room.ID != m.id || room.Version != m.version || m.version >= 9007199254740991 || m.head >= 9007199254740991 {
				return nil, 0, false, 0, c.Stale
			}
			cut = max(cut, m.head+1)
			all = append(all, restart.Prior{Room: room, Peer: m.peer})
		}
	}
	return all, total, total == len(all) && t.live(ctx), cut, nil
}

// A1 replacement always freezes, including friends. The new ID never gets
// a seat. Mirror RoomRows' v1 frame and verify the exact persisted ciphertext
// and plaintext before invalidating any stale room grants.
func (t registrationRooms) stageFrozen(ctx context.Context, tx *sql.Tx, g registrationGrant, old c.Key, cut uint64, routes []restart.Route) error {
	if g != t.grant || tx == nil || t.live == nil || !t.live(ctx) || !old.Valid() || old != t.owner ||
		cut == 0 || cut > 9007199254740991 {
		return c.Denied
	}
	v := t.rooms
	for _, route := range routes {
		room, exists, err := v.LockDirect(ctx, tx, old, route.Peer)
		if err != nil || !exists {
			return c.Stale
		}
		expected, err := restart.Rebind(restart.Prior{Room: room, Peer: route.Peer}, old, c.Key{}, cut, false)
		if err != nil || !reflect.DeepEqual(route, expected) {
			return c.Stale
		}
		a, b := registrationKeys(old, route.Peer)
		tag, err := v.PairIndex(ctx, c.Direct, a, b)
		if err != nil || !registrationIndex.MatchString(tag) {
			return c.Denied
		}
		data, err := json.Marshal(frozenSeats(expected, old))
		if err != nil {
			return c.Unavailable
		}
		aad := registrationRoomAAD(v.Environment, room.ID, expected.Room.Version, tag)
		input := bytes.Clone(data)
		sealed, err := v.Seal(ctx, bytes.Clone(aad), input)
		if err != nil || len(sealed) == 0 || len(sealed) > (4<<20)+32 || bytes.Equal(sealed, data) || !t.live(ctx) {
			clear(input)
			clear(sealed)
			clear(data)
			return c.Unavailable
		}
		var stored []byte
		const update = `UPDATE authority.room r SET revision=revision+1,head=$5,sealed=$6
 WHERE environment=$1 AND room_id=$2 AND kind='direct' AND pair_index=$3 AND revision=$4 AND head<$5
 AND NOT EXISTS(SELECT FROM m2.message_rows m WHERE m.room=r.room_id AND m.seq>r.head)
 RETURNING sealed`
		saved := tx.QueryRowContext(ctx, update, v.Environment, room.ID, tag, room.Version, cut, sealed).Scan(&stored) == nil && bytes.Equal(stored, sealed)
		clear(input)
		clear(sealed)
		if !saved {
			clear(data)
			return c.Stale
		}
		check, err := v.Open(ctx, aad, stored)
		same := err == nil && bytes.Equal(data, check)
		clear(check)
		clear(data)
		if !same || !t.live(ctx) || t.cutRights(ctx, tx, room, old) != nil {
			return c.Stale
		}
	}
	return nil
}

func (t registrationRooms) cutRights(ctx context.Context, tx *sql.Tx, room c.Room, old c.Key) error {
	env := t.grant.key.Environment
	for _, step := range []struct {
		q    string
		args []any
	}{
		{`UPDATE authority.lease SET revoked_at=$3 WHERE environment=$1 AND room_id=$2 AND revoked_at IS NULL`, []any{env, room.ID, t.grant.revision}},
		{`DELETE FROM m2.object_leases WHERE room=$1 AND room_rev<=$2`, []any{room.ID, room.Version}},
		{`DELETE FROM m2.object_grants WHERE room=$1 AND room_version<=$2 AND NOT revoked`, []any{room.ID, room.Version}},
		{`UPDATE m2.reference_leases SET revoked=true WHERE room=$1 AND NOT revoked
 AND (purpose IN ('message','copy_message','quote','group_rename','group_avatar','group_description','group_timer','group_pin')
 OR (owner_id=$2 AND generation=$3 AND purpose='draft_text'))`, []any{room.ID, old.ID, old.Generation}},
		{`UPDATE m2.drafts SET revision=revision+1,text_ref='',ref_version=0
 WHERE room=$1 AND owner_id=$2 AND generation=$3 AND (text_ref<>'' OR ref_version<>0)`, []any{room.ID, old.ID, old.Generation}},
	} {
		if _, err := tx.ExecContext(ctx, step.q, step.args...); err != nil || !t.live(ctx) {
			return c.Unavailable
		}
	}
	var clean bool
	if tx.QueryRowContext(ctx, `SELECT NOT EXISTS(SELECT FROM authority.lease WHERE environment=$1 AND room_id=$2 AND revoked_at IS NULL)
 AND NOT EXISTS(SELECT FROM m2.object_leases WHERE room=$2)
 AND NOT EXISTS(SELECT FROM m2.object_grants WHERE room=$2 AND NOT revoked)`, env, room.ID).Scan(&clean) != nil || !clean {
		return c.Stale
	}
	return nil
}
