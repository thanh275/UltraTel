package m3flow

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"math"
	"reflect"
	"regexp"
	"sort"
	"time"

	"ultratel.local/chat/internal/admin"
	c "ultratel.local/chat/internal/chatcore"
	g "ultratel.local/chat/internal/groups"
	p "ultratel.local/chat/internal/profile"
	q "ultratel.local/chat/internal/quota"
	rr "ultratel.local/chat/internal/restart"
	r "ultratel.local/chat/internal/retention"
)

const roomLimit = 1<<53 - 1

var roomIndexPattern = regexp.MustCompile(`^[a-f0-9]{64}$`)
var roomSubjectPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,96}$`)

// RoomRows is shared by the chat writer and the restricted delivery reader
// on separate connections to the same primary. No method starts a transaction.
type RoomRows struct {
	DB                               *sql.DB
	Environment                      string
	Directory                        p.DirectoryVault
	Current                          LockSession
	Seal, Open, SealGroup, OpenGroup func(context.Context, []byte, []byte) ([]byte, error)
	PairIndex                        func(context.Context, string, c.Key, c.Key) (string, error)
}

type roomState struct {
	room   c.Room
	policy r.Policy
	head   uint64
	pair   string
	route  *rr.Route
	group  groupState
}

type roomEntry struct {
	Key  c.Key
	Seat c.Seat
}
type seatRecord struct {
	Seats []roomEntry
	Route *roomRoute
}
type roomRoute struct {
	Peer, Next           c.Key
	Name, Avatar, Notice string
	Seq                  uint64
	Frozen               bool
}

func roomKeyValid(k c.Key) bool {
	return roomSubjectPattern.MatchString(k.ID) && k.Generation > 0 && k.Generation <= math.MaxInt64
}
func roomKeyLess(a, b c.Key) bool {
	if a.ID == b.ID {
		return a.Generation < b.Generation
	}
	return a.ID < b.ID
}
func orderedRoomKeys[T any](values map[c.Key]T) []c.Key {
	keys := make([]c.Key, 0, len(values))
	for k := range values {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return roomKeyLess(keys[i], keys[j]) })
	return keys
}
func roomExec(ctx context.Context, tx *sql.Tx, query string, args ...any) error {
	result, err := tx.ExecContext(ctx, query, args...)
	if err != nil || result == nil || ctx.Err() != nil {
		return c.Unavailable
	}
	n, err := result.RowsAffected()
	if err != nil || ctx.Err() != nil {
		return c.Unavailable
	}
	if n != 1 {
		return c.Stale
	}
	return nil
}

func (v RoomRows) Configured() bool {
	d := v.Directory
	return v.DB != nil && roomSubjectPattern.MatchString(v.Environment) && d.Environment == v.Environment &&
		d.Seal != nil && d.Open != nil && d.PhoneIndex != nil && d.QRIndex != nil && v.Current != nil && v.Seal != nil &&
		v.Open != nil && v.SealGroup != nil && v.OpenGroup != nil && v.PairIndex != nil
}

func (v RoomRows) control(ctx context.Context, tx *sql.Tx) (uint64, error) {
	if nilObjectDependency(ctx) || ctx.Err() != nil || tx == nil || !v.Configured() {
		return 0, c.Unavailable
	}
	var rev uint64
	if tx.QueryRowContext(ctx, `SELECT revision FROM d1.control WHERE singleton AND environment=$1
 AND current_setting('transaction_isolation')='serializable' FOR UPDATE`, v.Environment).Scan(&rev) != nil ||
		rev == 0 || rev > roomLimit || ctx.Err() != nil {
		return 0, c.Unavailable
	}
	return rev, nil
}

func (v RoomRows) authorize(ctx context.Context, tx *sql.Tx, k c.Key, group string) error {
	if _, err := v.control(ctx, tx); err != nil {
		return err
	}
	var epoch int64
	if !roomKeyValid(k) || tx.QueryRowContext(ctx, `SELECT epoch FROM d1.accounts WHERE id=$1 AND generation=$2 AND status='active' FOR SHARE`, k.ID, k.Generation).Scan(&epoch) != nil || epoch <= 0 {
		return c.Denied
	}
	svc := admin.Service{DB: v.DB, Environment: v.Environment}
	if svc.Authorize(ctx, tx, "activity", k, epoch, group) != nil || ctx.Err() != nil {
		return c.Denied
	}
	return nil
}
func (v RoomRows) limits(ctx context.Context, tx *sql.Tx, k c.Key) (q.Policy, error) {
	svc := admin.Service{DB: v.DB, Environment: v.Environment}
	limits, err := svc.Quota(ctx, tx, k)
	if err != nil || limits.Revision == 0 || ctx.Err() != nil {
		return q.Policy{}, c.Unavailable
	}
	if _, err = limits.Limit(k); err != nil {
		return q.Policy{}, err
	}
	return limits, nil
}

func (v RoomRows) refresh(ctx context.Context, tx *sql.Tx, a c.Actor) (c.Actor, error) {
	if !validSession(a) || v.Current == nil || tx == nil || nilObjectDependency(ctx) || ctx.Err() != nil {
		return c.Actor{}, c.Denied
	}
	fresh, err := v.Current(ctx, tx, a.Ticket)
	if err != nil || ctx.Err() != nil || fresh.Ticket != a.Ticket || !validSession(fresh) || fresh.At.Before(a.At) {
		return c.Actor{}, c.Denied
	}
	return fresh, nil
}

func (v RoomRows) aad(s roomState) []byte {
	raw, _ := json.Marshal([]any{"authority.room.v1", v.Environment, s.room.ID, s.room.Kind, s.room.Version, s.pair})
	return raw
}

func (v RoomRows) pair(ctx context.Context, kind string, a, b c.Key) (string, error) {
	if !roomKeyValid(a) || kind == c.Direct && (!roomKeyValid(b) || a.ID == b.ID) || kind == c.Saved && b != (c.Key{}) || kind != c.Direct && kind != c.Saved {
		return "", c.Invalid
	}
	if kind == c.Direct && roomKeyLess(b, a) {
		a, b = b, a
	}
	tag, err := v.PairIndex(ctx, kind, a, b)
	if err != nil || !roomIndexPattern.MatchString(tag) || ctx.Err() != nil {
		return "", c.Unavailable
	}
	return tag, nil
}

func (v RoomRows) seatBytes(ctx context.Context, s roomState) ([]byte, error) {
	room := s.room
	if room.Kind == c.Direct && len(room.Members) != 2 || room.Kind == c.Saved && len(room.Members) != 1 || room.Kind != c.Direct && room.Kind != c.Saved {
		return nil, c.Stale
	}
	var x seatRecord
	keys := orderedRoomKeys(room.Members)
	var other c.Key
	if len(keys) > 1 {
		other = keys[1]
	}
	tag, err := v.pair(ctx, room.Kind, keys[0], other)
	if err != nil || tag != s.pair {
		return nil, c.Stale
	}
	for _, k := range keys {
		seat := room.Members[k]
		if seat.ClearedThrough > s.head || seat.Cutover > s.head || seat.HistoryFloor > s.head+1 || seat.Role != "" ||
			(!seat.Active && (s.route == nil || !s.route.Frozen || s.route.Peer == k || seat != (c.Seat{}))) ||
			(seat.Cutover > 0 && s.route == nil) {
			return nil, c.Stale
		}
		x.Seats = append(x.Seats, roomEntry{k, seat})
	}
	if t := s.route; t != nil {
		if room.Kind != c.Direct || !reflect.DeepEqual(t.Room, room) || t.Seq == 0 || t.Seq > s.head || !room.Members[t.Peer].Active || room.Members[t.Peer].Cutover >= t.Seq {
			return nil, c.Stale
		}
		if t.Frozen {
			if t.Next != (c.Key{}) || t.Name != "Tài khoản đã xóa" || t.Avatar != "" || t.Notice != "" || room.Members[t.Peer].MaySend || room.Members[keys[0]].Active == room.Members[keys[1]].Active {
				return nil, c.Stale
			}
		} else if peer, ok := room.Peer(t.Peer); !ok || peer != t.Next || room.Members[peer].Cutover != t.Seq || t.Notice != rr.Notice || t.Name == "" {
			return nil, c.Stale
		}
		x.Route = &roomRoute{t.Peer, t.Next, t.Name, t.Avatar, t.Notice, t.Seq, t.Frozen}
	}
	return json.Marshal(x)
}

func (v RoomRows) openSeats(ctx context.Context, s *roomState, raw []byte) error {
	var x seatRecord
	if json.Unmarshal(raw, &x) != nil {
		return c.Stale
	}
	s.room.Members = map[c.Key]c.Seat{}
	for _, seat := range x.Seats {
		s.room.Members[seat.Key] = seat.Seat
	}
	if t := x.Route; t != nil {
		s.route = &rr.Route{Room: s.room, Peer: t.Peer, Next: t.Next, Name: t.Name, Avatar: t.Avatar, Notice: t.Notice, Seq: t.Seq, Frozen: t.Frozen}
	}
	canonical, err := v.seatBytes(ctx, *s)
	defer clear(canonical)
	if err != nil || !bytes.Equal(raw, canonical) {
		return c.Stale
	}
	return nil
}

func (v RoomRows) lock(ctx context.Context, tx *sql.Tx, id string) (roomState, error) {
	var none, s roomState
	if _, err := v.control(ctx, tx); err != nil {
		return none, err
	}
	if !privateRouteID.MatchString(id) {
		return none, c.Invalid
	}
	s.room.ID = id
	s.policy.Room = id
	var pair sql.NullString
	var sealed []byte
	const q = `SELECT kind,revision,head,policy_version,policy_unit,policy_amount,effective_after,pair_index,sealed
 FROM authority.room WHERE environment=$1 AND room_id=$2 FOR UPDATE`
	err := tx.QueryRowContext(ctx, q, v.Environment, id).Scan(&s.room.Kind, &s.room.Version, &s.head, &s.policy.Version, &s.policy.Value.Unit, &s.policy.Value.Amount, &s.policy.EffectiveAfter, &pair, &sealed)
	if err == sql.ErrNoRows {
		return none, c.Denied
	}
	if err != nil || ctx.Err() != nil {
		return none, c.Unavailable
	}
	if s.room.Version == 0 || s.room.Version > roomLimit || s.head > roomLimit || s.policy.Version == 0 || s.policy.Version > roomLimit ||
		s.policy.EffectiveAfter > s.head || len(sealed) == 0 || len(sealed) > (4<<20)+32 || pair.Valid == (s.room.Kind == c.Group) {
		return none, c.Stale
	}
	if _, err := s.policy.Value.End(time.Now().UTC()); err != nil {
		return none, c.Stale
	}
	s.pair = pair.String
	open := v.Open
	if s.room.Kind == c.Group {
		open = v.OpenGroup
	}
	raw, err := open(ctx, v.aad(s), sealed)
	defer clear(raw)
	if err != nil || len(raw) == 0 || len(raw) > 4<<20 || ctx.Err() != nil {
		return none, c.Unavailable
	}
	switch s.room.Kind {
	case c.Group:
		err = v.openGroup(ctx, tx, &s, raw)
	case c.Direct, c.Saved:
		err = v.openSeats(ctx, &s, raw)
	default:
		return none, c.Denied
	}
	if err != nil {
		return none, err
	}
	return s, nil
}

func (v RoomRows) save(ctx context.Context, tx *sql.Tx, old, s roomState) error {
	if _, err := v.control(ctx, tx); err != nil {
		return err
	}
	if !privateRouteID.MatchString(s.room.ID) || s.room.Version != old.room.Version+1 || s.room.Version > roomLimit ||
		s.policy.Room != s.room.ID || s.policy.Version == 0 || s.policy.Version > roomLimit || s.policy.EffectiveAfter > s.head ||
		s.head < old.head || s.head > roomLimit || old.room.Version > 0 && (old.room.ID != s.room.ID || old.room.Kind != s.room.Kind) {
		return c.Stale
	}
	if _, err := s.policy.Value.End(time.Now().UTC()); err != nil {
		return c.Invalid
	}
	var data []byte
	var err error
	var index any
	seal := v.Seal
	if s.room.Kind == c.Group {
		if s.pair != "" {
			return c.Stale
		}
		seal = v.SealGroup
		data, err = groupBytes(s)
	} else {
		index = s.pair
		data, err = v.seatBytes(ctx, s)
	}
	if err != nil {
		return err
	}
	defer clear(data)
	sealed, err := seal(ctx, v.aad(s), data)
	if err != nil || len(sealed) == 0 || len(sealed) > (4<<20)+32 || ctx.Err() != nil {
		return c.Unavailable
	}
	args := []any{v.Environment, s.room.ID, s.room.Kind, s.room.Version, s.head, s.policy.Version, s.policy.Value.Unit, s.policy.Value.Amount, s.policy.EffectiveAfter, index, sealed}
	if old.room.Version == 0 {
		return roomExec(ctx, tx, `INSERT INTO authority.room(environment,room_id,kind,revision,head,policy_version,policy_unit,policy_amount,effective_after,pair_index,sealed)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`, args...)
	}
	return roomExec(ctx, tx, `UPDATE authority.room SET revision=$4,head=$5,policy_version=$6,policy_unit=$7,policy_amount=$8,effective_after=$9,pair_index=$10,sealed=$11
 WHERE environment=$1 AND room_id=$2 AND kind=$3 AND revision=$12 AND head=$13 AND policy_version=$14`, append(args, old.room.Version, old.head, old.policy.Version)...)
}

func (s roomState) nextSeq(ctx context.Context, tx *sql.Tx) (uint64, error) {
	if s.head >= roomLimit || s.room.ID == "" {
		return 0, c.Stale
	}
	var behind bool
	if tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM m2.message_rows WHERE room=$1 AND seq>$2)`, s.room.ID, s.head).Scan(&behind) != nil || ctx.Err() != nil {
		return 0, c.Unavailable
	}
	if behind {
		return 0, c.Stale
	}
	return s.head + 1, nil
}

// ReserveSequence is shared by ordinary sends and copies. It never repairs a
// missing head from a partial message index. G1 saves its new head by room CAS.
func (v RoomRows) ReserveSequence(ctx context.Context, tx *sql.Tx, id string, version uint64) (uint64, error) {
	s, err := v.lock(ctx, tx, id)
	if err != nil {
		return 0, err
	}
	if s.room.Version != version {
		return 0, c.Stale
	}
	seq, err := s.nextSeq(ctx, tx)
	if err != nil {
		return 0, err
	}
	if err = roomExec(ctx, tx, `UPDATE authority.room SET head=$4 WHERE environment=$1 AND room_id=$2 AND revision=$3 AND head=$5`, v.Environment, id, version, seq, s.head); err != nil {
		return 0, err
	}
	return seq, nil
}

func (v RoomRows) liveDirectory(ctx context.Context, tx *sql.Tx, keys map[c.Key]bool) (p.Directory, error) {
	out := p.Directory{People: map[c.Key]p.Person{}}
	for _, k := range orderedRoomKeys(keys) {
		person, live, err := v.Directory.Current(ctx, tx, k)
		if err != nil {
			return p.Directory{}, err
		}
		if live {
			if person.Key != k || !person.Active || person.Version == 0 || ctx.Err() != nil {
				return p.Directory{}, c.Denied
			}
			out.People[k] = person
		}
	}
	return out, nil
}

// RoomContent is the locked view for the independently provisioned
// send/publication host. All writers reserve through ReserveSequence.
type RoomContent struct {
	Room      c.Room
	Group     g.Group
	Directory p.Directory
	Policy    r.Policy
	Through   uint64
	Route     *rr.Route
}

func (v RoomRows) LockContent(ctx context.Context, tx *sql.Tx, a c.Actor, id, kind string) (RoomContent, error) {
	var none RoomContent
	if err := v.authorize(ctx, tx, a.Key(), ""); err != nil {
		return none, err
	}
	s, err := v.lock(ctx, tx, id)
	if err != nil {
		return none, err
	}
	current, err := v.refresh(ctx, tx, a)
	if err != nil {
		return none, err
	}
	if s.room.Kind == c.Group {
		s.room = s.group.value.Room(kind, current.At)
	}
	if s.room.Check(current) != nil {
		return none, c.Denied
	}
	keys := map[c.Key]bool{}
	for k, seat := range s.room.Members {
		if seat.Active {
			keys[k] = true
		}
	}
	directory, err := v.liveDirectory(ctx, tx, keys)
	if err != nil || !directory.Live(current.Key()) {
		return none, c.Denied
	}
	// Directory reads can wait on profile locks. Recheck the same device
	// before exposing content and use the fresh time for group policy.
	fresh, err := v.refresh(ctx, tx, current)
	if err != nil || s.room.Check(fresh) != nil {
		return none, c.Denied
	}
	if s.room.Kind == c.Group {
		s.room = s.group.value.Room(kind, fresh.At)
	}
	return RoomContent{Room: s.room, Group: s.group.value, Directory: directory, Policy: s.policy, Through: s.head, Route: s.route}, nil
}

// LockRoom returns only a current member's view. Invitations use the separate
// non-member preview projection with its own exact link verification.
func (v RoomRows) LockRoom(ctx context.Context, tx *sql.Tx, k c.Key, id string) (c.Room, g.Group, error) {
	if err := v.authorize(ctx, tx, k, ""); err != nil {
		return c.Room{}, g.Group{}, err
	}
	if _, live, err := v.Directory.Current(ctx, tx, k); err != nil || !live {
		return c.Room{}, g.Group{}, c.Denied
	}
	s, err := v.lock(ctx, tx, id)
	if err != nil {
		return c.Room{}, g.Group{}, err
	}
	if _, ok := s.room.Seat(k); !ok {
		return c.Room{}, g.Group{}, c.Denied
	}
	if s.room.Kind == c.Direct {
		peer, ok := s.room.Peer(k)
		if !ok {
			return c.Room{}, g.Group{}, c.Denied
		}
		if _, live, err := v.Directory.Current(ctx, tx, peer); err != nil || !live {
			return c.Room{}, g.Group{}, c.Denied
		}
	}
	return s.room, s.group.value, nil
}

func (v RoomRows) LockDirect(ctx context.Context, tx *sql.Tx, a, b c.Key) (c.Room, bool, error) {
	if _, err := v.control(ctx, tx); err != nil {
		return c.Room{}, false, err
	}
	tag, err := v.pair(ctx, c.Direct, a, b)
	if err != nil {
		return c.Room{}, false, err
	}
	var id string
	err = tx.QueryRowContext(ctx, `SELECT room_id FROM authority.room WHERE environment=$1 AND pair_index=$2 FOR UPDATE`, v.Environment, tag).Scan(&id)
	if err == sql.ErrNoRows {
		return c.Room{}, false, nil
	}
	if err != nil {
		return c.Room{}, false, c.Unavailable
	}
	s, err := v.lock(ctx, tx, id)
	if err != nil {
		return c.Room{}, false, err
	}
	if peer, ok := s.room.Peer(a); !ok || peer != b || s.pair != tag {
		return c.Room{}, false, c.Stale
	}
	return s.room, true, nil
}

func (v RoomRows) insertSeats(ctx context.Context, tx *sql.Tx, kind, id string, a, b c.Key) error {
	if _, err := v.control(ctx, tx); err != nil {
		return err
	}
	index, err := v.pair(ctx, kind, a, b)
	if err != nil {
		return err
	}
	seats := map[c.Key]c.Seat{a: {Active: true, MaySend: true, HistoryFloor: 1}}
	if kind == c.Direct {
		seats[b] = seats[a]
	}
	for _, k := range orderedRoomKeys(seats) {
		if _, err := v.Directory.LockPerson(ctx, tx, k); err != nil {
			return err
		}
	}
	s := roomState{room: c.Room{ID: id, Version: 1, Kind: kind, Members: seats}, pair: index, policy: r.Policy{Room: id, Version: 1, Value: r.Period{Unit: "off"}}}
	if err = v.save(ctx, tx, roomState{}, s); err != nil {
		return err
	}
	got, err := v.lock(ctx, tx, id)
	if err != nil || !reflect.DeepEqual(got, s) {
		return c.Stale
	}
	return nil
}

func (v RoomRows) InsertDirect(ctx context.Context, tx *sql.Tx, a, b c.Key, id string) error {
	if _, found, err := v.LockDirect(ctx, tx, a, b); err != nil {
		return err
	} else if found {
		return c.Stale
	}
	return v.insertSeats(ctx, tx, c.Direct, id, a, b)
}
func (v RoomRows) InsertSaved(ctx context.Context, tx *sql.Tx, k c.Key, id string) error {
	return v.insertSeats(ctx, tx, c.Saved, id, k, c.Key{})
}
