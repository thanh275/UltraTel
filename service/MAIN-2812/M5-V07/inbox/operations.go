// Additional source for m5inbox on a fresh copy only. No listener or bootstrap.
package inbox

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"time"
	"ultratel.local/chat/internal/admin"
	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
	"ultratel.local/chat/internal/groups"
	"ultratel.local/chat/internal/m3flow"
	"ultratel.local/chat/internal/media"
	"ultratel.local/chat/internal/messages"
	"ultratel.local/chat/internal/profile"
	"ultratel.local/chat/internal/rtc"
	"ultratel.local/chat/internal/storage"
	history "ultratel.local/chat/internal/sync"
	d "ultratel.local/chat/m5delivery"
)

// Server-internal only. Use an independent, restricted primary DB connector.
// Each source must lock authoritative rows in the supplied tx, keep them until
// commit, return detached snapshots, and never open a network operation, end
// the transaction or accept permission claims, offsets or grants from a client.
type RoomDB struct {
	Primary     *sql.DB
	Environment string
}
type RoomKey struct {
	ID, Kind string
	Version  uint64
}
type RoomSource interface {
	LockRoom(context.Context, *sql.Tx, c.Key, string) (c.Room, groups.Group, error)
}
type HistorySource interface {
	RoomSource
	LockHistory(context.Context, *sql.Tx, c.Key, string, string, bool) (profile.Directory, []messages.Message, *history.Cursor, error)
}
type ObjectSource interface {
	RoomSource
	LockObject(context.Context, *sql.Tx, c.Key, string, string) (media.Row, media.Context, storage.Grant, error)
}
type CallSource interface {
	RoomSource
	LockCall(context.Context, *sql.Tx, c.Key, string, string, string) (rtc.Authority, rtc.Capabilities, error)
}
type roomWork struct {
	service admin.Service
	view    d.Scope
	group   groups.Group
	refs    map[string]string
	expires time.Time
}

// Resolve D1 before the A3 ticket, then the G1 seat. Never stamp a ticket with
// today's account epoch; require equality with the one stored at admission.
func (db RoomDB) lockView(ctx context.Context, tx *sql.Tx, t devices.Ticket, k RoomKey, source RoomSource) (roomWork, error) {
	var none roomWork
	id := c.Key{ID: t.Scope.Account, Generation: t.Scope.Generation}
	store := sessionStore{db.Environment, t}
	if tx == nil || source == nil || !store.subject(db.Environment, id) || !token.MatchString(k.ID) || k.Version == 0 || ctx.Err() != nil {
		return none, c.Denied
	}
	group := ""
	switch k.Kind {
	case c.Group:
		group = k.ID
	case c.Direct, c.Saved:
	default:
		return none, c.Denied
	}
	var rev, epoch int64
	if tx.QueryRowContext(ctx, `SELECT revision FROM d1.control WHERE singleton AND environment=$1 FOR UPDATE`, db.Environment).Scan(&rev) != nil || rev <= 0 || rev > 9007199254740991 {
		return none, c.Unavailable
	}
	if tx.QueryRowContext(ctx, `SELECT epoch FROM d1.accounts WHERE id=$1 AND generation=$2 AND status='active' FOR SHARE`, id.ID, id.Generation).Scan(&epoch) != nil || epoch <= 0 {
		return none, c.Denied
	}
	svc := admin.Service{DB: db.Primary, Environment: db.Environment}
	if svc.Authorize(ctx, tx, "activity", id, epoch, group) != nil {
		return none, c.Denied
	}
	reg, issued, err := store.LockSession(ctx, tx, db.Environment, id, t.Scope.Device)
	if err != nil || issued != epoch {
		return none, c.Denied
	}
	room, g, err := source.LockRoom(ctx, tx, id, k.ID)
	if err != nil || room.ID != k.ID || room.Kind != k.Kind || room.Version != k.Version || ctx.Err() != nil {
		return none, c.Stale
	}
	actor := c.Actor{Registry: reg, Ticket: t, At: time.Now().UTC()}
	if group != "" {
		if g.ID != k.ID || g.Version != k.Version {
			return none, c.Stale
		}
		room = g.Room("", actor.At)
	} else if g.ID != "" {
		return none, c.Denied
	}
	if room.Kind == c.Direct {
		if _, ok := room.Peer(id); !ok {
			return none, c.Denied
		}
	}
	v := d.Scope{Actor: actor, Room: room, AccountEpoch: issued}
	if d.CheckRoom(ctx, tx, svc, v) != nil {
		return none, c.Denied
	}
	return roomWork{service: svc, view: v, group: g, refs: make(map[string]string)}, nil
}

// Reuse only a non-revoked membership fence for this exact subject, device,
// issue epoch, room, domain and session lifetime. Not a bearer capability.
// The domain-specific check is mandatory even for a previously recorded fence.
func (w *roomWork) reserve(ctx context.Context, tx *sql.Tx, domain string) error {
	v := w.view
	t := v.Actor.Ticket
	k := v.Actor.Key()
	switch domain {
	case "group":
		if v.Room.Kind != c.Group {
			return c.Denied
		}
	case "calls", "media", "sync":
	default:
		return c.Denied
	}
	if ctx.Err() != nil || tx == nil || w.refs[domain] != "" {
		return c.Denied
	}
	var grp any
	if v.Room.Kind == c.Group {
		grp = v.Room.ID
	}
	args := []any{w.service.Environment, domain, k.ID, k.Generation, t.Scope.Device, t.Epoch, v.AccountEpoch, v.Room.ID, grp, t.Scope.PinEpoch}
	const lookup = `SELECT l.reference,l.valid_until FROM authority.lease l JOIN authority.device x
 ON (x.environment,x.account_id,x.generation,x.device_id)=(l.environment,l.account_id,l.generation,l.device_id)
 WHERE l.environment=$1 AND l.domain=$2 AND l.account_id=$3 AND l.generation=$4 AND l.device_id=$5
 AND l.device_epoch=$6 AND l.issued_epoch=$7 AND l.room_id=$8 AND l.group_id IS NOT DISTINCT FROM $9::text
 AND l.revoked_at IS NULL AND l.valid_until>clock_timestamp() AND l.valid_until<=x.valid_until
 AND x.pin_epoch=$10 AND x.device_epoch=l.device_epoch AND x.issued_epoch=l.issued_epoch
 AND x.unlocked AND NOT x.revoked AND NOT x.remote_locked ORDER BY l.valid_until DESC,l.reference LIMIT 1 FOR SHARE OF l`
	var ref string
	var end time.Time
	err := tx.QueryRowContext(ctx, lookup, args...).Scan(&ref, &end)
	if err == sql.ErrNoRows {
		var buf [24]byte
		if _, err = rand.Read(buf[:]); err != nil {
			return c.Unavailable
		}
		ref = hex.EncodeToString(buf[:])
		const add = `INSERT INTO authority.lease(environment,domain,reference,account_id,generation,device_id,device_epoch,issued_epoch,room_id,group_id,valid_until)
 SELECT x.environment,$2::text,$11::text,x.account_id,x.generation,x.device_id,x.device_epoch,x.issued_epoch,$8::text,$9::text,x.valid_until
 FROM authority.device x WHERE x.environment=$1 AND x.account_id=$3 AND x.generation=$4 AND x.device_id=$5
 AND x.device_epoch=$6 AND x.issued_epoch=$7 AND x.pin_epoch=$10 AND x.valid_until>clock_timestamp()
 AND x.unlocked AND NOT x.revoked AND NOT x.remote_locked AND x.session_digest IS NOT NULL RETURNING valid_until`
		err = tx.QueryRowContext(ctx, add, append(args, ref)...).Scan(&end)
	}
	if err != nil || !token.MatchString(ref) || !end.After(time.Now()) || ctx.Err() != nil {
		return c.Unavailable
	}
	if err = CheckLease(ctx, tx, w.service, v, domain, ref); err != nil {
		return c.Denied
	}
	w.refs[domain] = ref
	if w.expires.IsZero() || end.Before(w.expires) {
		w.expires = end.UTC()
	}
	return nil
}

// No partial result on cancellation, role change, expiry or an unknown commit.
// The consumer still revalidates before actual dispatch outside this transaction.
func withRoom[T any](ctx context.Context, db RoomDB, t devices.Ticket, k RoomKey, source RoomSource, domain string, read func(*sql.Tx, roomWork) (T, error)) (T, error) {
	var zero T
	if db.Primary == nil || ctx.Err() != nil || !token.MatchString(db.Environment) || read == nil {
		return zero, c.Unavailable
	}
	tx, err := db.Primary.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return zero, c.Unavailable
	}
	defer tx.Rollback()
	w, err := db.lockView(ctx, tx, t, k, source)
	if err != nil {
		return zero, err
	}
	domains := []string{domain}
	if k.Kind == c.Group {
		domains = []string{"group", domain}
	}
	for _, kind := range domains {
		if err = w.reserve(ctx, tx, kind); err != nil {
			return zero, err
		}
	}
	w.view.Actor.At = time.Now().UTC()
	if !w.expires.After(w.view.Actor.At) || w.view.Room.Check(w.view.Actor) != nil {
		return zero, c.Denied
	}
	result, err := read(tx, w)
	if err != nil {
		return zero, err
	}
	for _, kind := range domains {
		if CheckLease(ctx, tx, w.service, w.view, kind, w.refs[kind]) != nil {
			return zero, c.Denied
		}
	}
	if ctx.Err() != nil || !w.expires.After(time.Now()) || tx.Commit() != nil || ctx.Err() != nil || !w.expires.After(time.Now()) {
		return zero, c.Unavailable
	}
	return result, nil
}

// Local search requests more authorized pages; no plaintext query is sent.
// Store Window.Next server-side and send only an opaque handle, never the cursor.
func (db RoomDB) History(ctx context.Context, t devices.Ticket, k RoomKey, src HistorySource, cursor string, search bool, limit int) (history.Window, error) {
	if src == nil || limit < 1 || limit > 100 || cursor != "" && !token.MatchString(cursor) {
		return history.Window{}, c.Invalid
	}
	return withRoom(ctx, db, t, k, src, "sync", func(tx *sql.Tx, w roomWork) (history.Window, error) {
		a := w.view.Actor
		dir, items, cur, err := src.LockHistory(ctx, tx, a.Key(), k.ID, cursor, search)
		if err != nil || (cursor == "") != (cur == nil) || ctx.Err() != nil {
			return history.Window{}, c.Stale
		}
		a.At = time.Now().UTC()
		if search {
			return history.SearchPage(a, dir, w.view.Room, items, cur, limit)
		}
		return history.Page(a, dir, w.view.Room, items, cur, limit)
	})
}

// Return an internal GET permit only. No signed URL, read or network handoff.
func (db RoomDB) ReadObject(ctx context.Context, t devices.Ticket, k RoomKey, src ObjectSource, ref string, ttl time.Duration) (storage.Permit, error) {
	if src == nil || !token.MatchString(ref) || ttl <= 0 || ttl > 5*time.Minute {
		return storage.Permit{}, c.Invalid
	}
	permit, err := withRoom(ctx, db, t, k, src, "media", func(tx *sql.Tx, w roomWork) (storage.Permit, error) {
		a := w.view.Actor
		row, st, grant, err := src.LockObject(ctx, tx, a.Key(), k.ID, ref)
		if err != nil || row.Reference.ID != ref || row.Message.Room != k.ID || row.Link || grant.Until.IsZero() || ctx.Err() != nil {
			return storage.Permit{}, c.Denied
		}
		st.Room = w.view.Room
		st.Members = w.group
		if grant.Until.After(w.expires) {
			grant.Until = w.expires
		}
		a.At = time.Now().UTC()
		return m3flow.Read(a, row, st, grant, ttl)
	})
	if err != nil {
		return storage.Permit{}, err
	}
	if ctx.Err() != nil || !permit.Until.After(time.Now()) {
		return storage.Permit{}, c.Denied
	}
	return permit, nil
}

// New admission only. Continuation of an existing call during local chat lock
// is a separate M4 path. Never send a grant or device ticket to the browser.
func (db RoomDB) AdmitCall(ctx context.Context, t devices.Ticket, k RoomKey, src CallSource, call string) (rtc.Grant, error) {
	if src == nil || !token.MatchString(call) || k.Kind != c.Group && k.Kind != c.Direct {
		return rtc.Grant{}, c.Invalid
	}
	grant, err := withRoom(ctx, db, t, k, src, "calls", func(tx *sql.Tx, w roomWork) (rtc.Grant, error) {
		a := w.view.Actor
		auth, caps, err := src.LockCall(ctx, tx, a.Key(), t.Scope.Device, k.ID, call)
		if err != nil || auth.Binding.Room != k.ID || auth.Binding.Call != call || auth.Group != (k.Kind == c.Group) || ctx.Err() != nil {
			return rtc.Grant{}, c.Denied
		}
		a.At = time.Now().UTC()
		if auth.Group && !w.group.Can(a.Key(), "call", c.Key{}, a.At) {
			return rtc.Grant{}, c.Denied
		}
		if auth.Until.After(w.expires) {
			auth.Until = w.expires
		}
		g, err := rtc.AuthorizeRoom(a, auth, caps)
		if err != nil || g.Validate(a, auth, caps) != nil {
			return rtc.Grant{}, c.Denied
		}
		return g, nil
	})
	if err != nil {
		return rtc.Grant{}, err
	}
	if ctx.Err() != nil || !grant.Until.After(time.Now()) {
		return rtc.Grant{}, c.Denied
	}
	return grant, nil
}
