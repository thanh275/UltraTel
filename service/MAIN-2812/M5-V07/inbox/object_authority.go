package inbox

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"strings"
	"time"
	"unicode/utf8"

	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
	"ultratel.local/chat/internal/m3flow"
	"ultratel.local/chat/internal/media"
	p "ultratel.local/chat/internal/profile"
	s "ultratel.local/chat/internal/storage"
)

// ObjectAuthority supplies the physical metadata to both ObjectReadRows
// and RoomDB. It never mints an ACL or substitutes an owner grant.
type ObjectAuthority struct {
	RoomAuthority
	Zone       string
	Seal, Open func(context.Context, []byte, []byte) ([]byte, error)
	tx         *sql.Tx
	ticket     devices.Ticket
}

var _ ObjectSource = ObjectAuthority{}

type actorObjectSource interface {
	forRead(devices.Ticket) ObjectSource
}

var _ actorObjectSource = ObjectAuthority{}

// No mutable ticket state is stored on the shared room source. Only
// RoomDelivery constructs this adapter. RoomDB owns the transaction.
type ticketObjectSource struct {
	ObjectAuthority
	requested devices.Ticket
}

func (v ObjectAuthority) Configured() bool {
	return v.Rows.Configured() && v.Zone != "" && strings.TrimSpace(v.Zone) == v.Zone && utf8.ValidString(v.Zone) && v.Seal != nil && v.Open != nil
}
func (v ObjectAuthority) forRead(t devices.Ticket) ObjectSource {
	if !v.Configured() || v.tx != nil || v.ticket != (devices.Ticket{}) || !t.Scope.Valid() || t.Epoch == 0 || t.Session == "" {
		return nil
	}
	return ticketObjectSource{ObjectAuthority: v, requested: t}
}
func (v ticketObjectSource) LockObject(ctx context.Context, tx *sql.Tx, k c.Key, room, ref string) (media.Row, media.Context, s.Grant, error) {
	bound := v.ObjectAuthority
	if tx == nil || bound.tx != nil || bound.ticket != (devices.Ticket{}) || v.requested.Scope.Account != k.ID || v.requested.Scope.Generation != k.Generation {
		return media.Row{}, media.Context{}, s.Grant{}, c.Denied
	}
	bound.tx, bound.ticket = tx, v.requested
	return bound.LockObject(ctx, tx, k, room, ref)
}

func (v ObjectAuthority) scope(ctx context.Context, tx *sql.Tx) error {
	if missingReceiver(ctx) || ctx.Err() != nil || tx == nil || !v.Configured() || v.tx != nil && v.tx != tx {
		return c.Unavailable
	}
	var revision uint64
	if tx.QueryRowContext(ctx, `SELECT revision FROM d1.control WHERE singleton AND environment=$1
 AND current_setting('transaction_isolation')='serializable' FOR UPDATE`, v.Rows.Environment).Scan(&revision) != nil || revision == 0 {
		return c.Unavailable
	}
	return nil
}

func (v ObjectAuthority) objectAAD(id, version string, rev uint64) []byte {
	data, _ := json.Marshal([]any{"authority.finished_object.v1", v.Rows.Environment, v.Zone, id, version, rev})
	return data
}

func (v ObjectAuthority) physical(ctx context.Context, tx *sql.Tx, id string) (s.Object, uint64, error) {
	var none, object s.Object
	if err := v.scope(ctx, tx); err != nil {
		return none, 0, err
	}
	var version string
	var rev uint64
	var sealed []byte
	if id == "" || tx.QueryRowContext(ctx, `SELECT object_version,revision,sealed FROM authority.finished_object
 WHERE environment=$1 AND zone=$2 AND object_id=$3 FOR UPDATE`, v.Rows.Environment, v.Zone, id).Scan(&version, &rev, &sealed) != nil ||
		version == "" || rev < 1 || rev > 3 || len(sealed) == 0 || len(sealed) > (4<<20)+32 {
		return none, 0, c.Denied
	}
	raw, err := v.Open(ctx, v.objectAAD(id, version, rev), sealed)
	defer clear(raw)
	if err != nil || json.Unmarshal(raw, &object) != nil || ctx.Err() != nil {
		return none, 0, c.Unavailable
	}
	canonical, err := json.Marshal(object)
	defer clear(canonical)
	if err != nil || !bytes.Equal(raw, canonical) || object.ID != id || object.Version != version || object.Zone != v.Zone ||
		object.Ready != (rev < 3) || object.Fenced != (rev >= 2) || object.Deleted != (rev == 3) || !object.Owner.Valid() || object.Room == "" ||
		object.Hold == "" || object.Upload == "" || object.Expires.IsZero() {
		return none, 0, c.Stale
	}
	return object, rev, nil
}

func (v ObjectAuthority) saveObject(ctx context.Context, tx *sql.Tx, o s.Object, revision uint64) error {
	if err := v.scope(ctx, tx); err != nil {
		return err
	}
	if revision < 1 || revision > 3 || o.Zone != v.Zone || o.Ready != (revision < 3) || o.Fenced != (revision >= 2) || o.Deleted != (revision == 3) {
		return c.Stale
	}
	o.Expires = o.Expires.UTC()
	raw, err := json.Marshal(o)
	if err != nil {
		return c.Invalid
	}
	defer clear(raw)
	sealed, err := v.Seal(ctx, v.objectAAD(o.ID, o.Version, revision), raw)
	if err != nil || len(sealed) == 0 || len(sealed) > (4<<20)+32 || bytes.Equal(sealed, raw) || ctx.Err() != nil {
		return c.Unavailable
	}
	q := `INSERT INTO authority.finished_object(environment,zone,object_id,object_version,revision,sealed) VALUES($1,$2,$3,$4,$5,$6)`
	if revision > 1 {
		q = `UPDATE authority.finished_object SET revision=$5,sealed=$6
 WHERE environment=$1 AND zone=$2 AND object_id=$3 AND object_version=$4 AND revision=$5-1`
	}
	result, err := tx.ExecContext(ctx, q, v.Rows.Environment, v.Zone, o.ID, o.Version, revision, sealed)
	if err != nil {
		return c.Unavailable
	}
	if n, e := result.RowsAffected(); e != nil || n != 1 {
		return c.Stale
	}
	got, rev, err := v.physical(ctx, tx, o.ID)
	if err != nil || rev != revision || got != o {
		return c.Stale
	}
	return nil
}

// StoreFinished belongs inside the existing GuardFinish transaction after
// independent bucket verification. Copies do not create another physical row.
func (v ObjectAuthority) StoreFinished(ctx context.Context, tx *sql.Tx, a c.Actor, prior s.Object, evidence s.Evidence, object s.Object) error {
	if err := v.scope(ctx, tx); err != nil {
		return err
	}
	current, err := v.Rows.Current(ctx, tx, a.Ticket)
	if err != nil || current.Ticket != a.Ticket || current.At.Before(a.At) || current.Authorize() != nil {
		return c.Denied
	}
	room, group, err := v.LockRoom(ctx, tx, current.Key(), prior.Room)
	if err != nil {
		return err
	}
	if room.Kind == c.Group {
		room = group.Room(prior.Kind, current.At)
	}
	if room.Kind == c.Direct {
		peer, ok := room.Peer(current.Key())
		if !ok {
			return c.Denied
		}
		d, err := v.readDirectory(ctx, tx, current.Key(), room)
		if err != nil || !d.ResolvePolicy(peer, current.Key(), p.Message) {
			return c.Denied
		}
	}
	want, err := s.Complete(current, room, prior, v.Zone, evidence)
	if err != nil || want != object {
		return c.Stale
	}
	return v.saveObject(ctx, tx, object, 1)
}

// FenceFinished and ConfirmAbsent are for the trusted collector only.
// Its independent complete pending-upload and permit census remains required.
func (v ObjectAuthority) FenceFinished(ctx context.Context, tx *sql.Tx, want s.Object, census s.Census) error {
	got, rev, err := v.physical(ctx, tx, want.ID)
	want.Expires = want.Expires.UTC()
	if err != nil || got != want || rev != 1 {
		return c.Stale
	}
	next, err := s.Fence(got, census)
	if err != nil {
		return err
	}
	var live bool
	if tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM m2.object_refs WHERE object_id=$1 AND NOT revoked AND (expires IS NULL OR expires>clock_timestamp()))
 OR EXISTS(SELECT FROM m2.object_leases WHERE zone=$2 AND obj=$1 AND expires>clock_timestamp())`, got.ID, v.Zone).Scan(&live) != nil || live {
		return c.Denied
	}
	return v.saveObject(ctx, tx, next, 2)
}

func (v ObjectAuthority) ConfirmAbsent(ctx context.Context, tx *sql.Tx, want s.Object, census s.Census, absence s.Deletion) error {
	got, rev, err := v.physical(ctx, tx, want.ID)
	want.Expires = want.Expires.UTC()
	if err != nil || got != want || rev != 2 {
		return c.Stale
	}
	next, err := s.Confirm(got, census, absence)
	if err != nil {
		return err
	}
	return v.saveObject(ctx, tx, next, 3)
}

func (v ObjectAuthority) readDirectory(ctx context.Context, tx *sql.Tx, k c.Key, room c.Room) (p.Directory, error) {
	d := p.Directory{People: map[c.Key]p.Person{}}
	keys := []c.Key{k}
	if room.Kind == c.Direct {
		peer, ok := room.Peer(k)
		if !ok {
			return p.Directory{}, c.Denied
		}
		keys = append(keys, peer)
	}
	for _, key := range keys {
		person, live, err := v.Rows.Directory.Current(ctx, tx, key)
		if err != nil || !live {
			return p.Directory{}, c.Denied
		}
		d.People[key] = person
	}
	if room.Kind == c.Direct && d.Blocked(k, keys[1]) {
		return p.Directory{}, c.Denied
	}
	return d, nil
}

func (v ObjectAuthority) LockRead(ctx context.Context, tx *sql.Tx, a c.Actor, room, id string) (media.Context, error) {
	var none media.Context
	if err := v.scope(ctx, tx); err != nil {
		return none, err
	}
	if a.Authorize() != nil || v.tx != nil && v.ticket != a.Ticket {
		return none, c.Denied
	}
	current, err := v.Rows.Current(ctx, tx, a.Ticket)
	if err != nil || current.Ticket != a.Ticket || current.At.Before(a.At) || current.Authorize() != nil {
		return none, c.Denied
	}
	currentRoom, group, err := v.LockRoom(ctx, tx, a.Key(), room)
	if err != nil || currentRoom.Check(current) != nil {
		return none, c.Denied
	}
	directory, err := v.readDirectory(ctx, tx, current.Key(), currentRoom)
	if err != nil {
		return none, err
	}
	object, rev, err := v.physical(ctx, tx, id)
	if err != nil || rev != 1 {
		return none, c.Denied
	}
	// The logical reference may target an independently forwarded object.
	// ObjectReadRows verifies the reference, message, room and exact A3 grant.
	return media.Context{Room: currentRoom, Members: group, Directory: directory, Zone: v.Zone, Object: object}, nil
}

func (v ObjectAuthority) LockObject(ctx context.Context, tx *sql.Tx, k c.Key, room, ref string) (media.Row, media.Context, s.Grant, error) {
	fail := func(err error) (media.Row, media.Context, s.Grant, error) {
		return media.Row{}, media.Context{}, s.Grant{}, err
	}
	if v.tx == nil || v.tx != tx || !v.Configured() || missingReceiver(ctx) || ctx.Err() != nil {
		return fail(c.Denied)
	}
	a, err := v.Rows.Current(ctx, tx, v.ticket)
	if err != nil || a.Ticket != v.ticket || a.Key() != k || a.Authorize() != nil {
		return fail(c.Denied)
	}
	rows := m3flow.ObjectReadRows{Zone: v.Zone, Lock: v.LockRead}
	row, state, grant, err := rows.ResolveRead(ctx, tx, a, room, ref)
	if err != nil {
		return fail(err)
	}
	current, err := v.Rows.Current(ctx, tx, v.ticket)
	if err != nil || current.Ticket != a.Ticket || current.At.Before(a.At) || state.Object.Kind != row.Message.Kind || ctx.Err() != nil {
		return fail(c.Denied)
	}
	if _, err = m3flow.Read(current, row, state, grant, 5*time.Minute); err != nil {
		return fail(err)
	}
	return row, state, grant, nil
}
