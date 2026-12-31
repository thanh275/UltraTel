package inbox

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"time"
	"ultratel.local/chat/internal/admin"
	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
	"ultratel.local/chat/internal/identity"
	d "ultratel.local/chat/m5delivery"
)

// Local to one invocation. The supervisor must resolve the ticket internally;
// callers do not get to select an epoch or submit a registry over the wire.
type sessionStore struct {
	environment string
	ticket      devices.Ticket
}

var _ CanonicalStore = sessionStore{}

func (s sessionStore) subject(env string, k c.Key) bool {
	t := s.ticket
	return token.MatchString(env) && env == s.environment && k.Valid() && token.MatchString(k.ID) && t.Scope.Valid() && t.Scope.Account == k.ID && t.Scope.Generation == k.Generation && t.Epoch > 0 && token.MatchString(t.Scope.Device) && t.Session != ""
}

// The parent owns the transaction and already locked the D1 rows. Only a
// restricted projection is loaded. Do not use it to enumerate other devices.
func (s sessionStore) LockSession(ctx context.Context, tx *sql.Tx, env string, k c.Key, device string) (devices.Registry, int64, error) {
	var zero, reg devices.Registry
	if tx == nil || ctx.Err() != nil || !s.subject(env, k) || device != s.ticket.Scope.Device {
		return zero, 0, c.Denied
	}
	const owner = `SELECT p.account_id,p.generation,p.pin_epoch,p.revision FROM authority.principal p
 WHERE p.environment=$1 AND p.account_id=$2 AND p.generation=$3 AND NOT EXISTS
 (SELECT FROM authority.retired r WHERE r.environment=p.environment AND r.account_id=p.account_id AND r.generation=p.generation) FOR SHARE OF p`
	o := &reg.Owner
	if tx.QueryRowContext(ctx, owner, env, k.ID, k.Generation).Scan(&o.ID, &o.Generation, &o.PinEpoch, &o.Revision) != nil || o.PinEpoch != s.ticket.Scope.PinEpoch || o.Revision == 0 {
		return zero, 0, c.Denied
	}
	const lookup = `SELECT device_id,device_epoch,revision,issued_epoch,session_digest,remote_locked,revoked,unlocked,failures,blocked_until,platform
 FROM authority.device WHERE environment=$1 AND account_id=$2 AND generation=$3 AND device_id=$4 AND pin_epoch=$5
 AND valid_until>clock_timestamp() AND (blocked_until IS NULL OR blocked_until<=clock_timestamp()) FOR SHARE`
	var m devices.Device
	var epoch int64
	var digest []byte
	var until sql.NullTime
	var platform string
	if tx.QueryRowContext(ctx, lookup, env, k.ID, k.Generation, device, o.PinEpoch).Scan(&m.ID, &m.Epoch, &m.Revision, &epoch, &digest, &m.Remote, &m.Revoked, &m.Unlocked, &m.Attempts.Failures, &until, &platform) != nil || epoch <= 0 || m.Revision == 0 || m.ID != device {
		return zero, 0, c.Denied
	}
	m.Info.Platform = identity.Platform(platform)
	if !m.Info.Platform.Mobile() && !m.Info.Platform.Desktop() {
		return zero, 0, c.Denied
	}
	expected := sha256.Sum256([]byte(s.ticket.Session))
	if subtle.ConstantTimeCompare(digest, expected[:]) != 1 || ctx.Err() != nil {
		return zero, 0, c.Denied
	}
	m.Session = s.ticket.Session
	m.Attempts.Account = o.ID
	m.Attempts.Generation = o.Generation
	m.Attempts.Device = m.ID
	if until.Valid {
		m.Attempts.Until = until.Time
	}
	reg.Machines = map[string]devices.Device{m.ID: m}
	if !reg.Authorize(s.ticket, time.Now().UTC()) {
		return zero, 0, c.Denied
	}
	return reg, epoch, nil
}
func (s sessionStore) LockSeat(ctx context.Context, tx *sql.Tx, env string, k c.Key) (c.Room, error) {
	var none, room c.Room
	if tx == nil || ctx.Err() != nil || !s.subject(env, k) {
		return none, c.Denied
	}
	const q = `SELECT room_id,revision,active,history_floor,cleared,cutover FROM authority.official
 WHERE environment=$1 AND account_id=$2 AND generation=$3 FOR SHARE`
	var seat c.Seat
	if tx.QueryRowContext(ctx, q, env, k.ID, k.Generation).Scan(&room.ID, &room.Version, &seat.Active, &seat.HistoryFloor, &seat.ClearedThrough, &seat.Cutover) != nil || !token.MatchString(room.ID) || !seat.Active || room.Version == 0 || ctx.Err() != nil {
		return none, c.Denied
	}
	room.Kind = c.Official
	room.Members = map[c.Key]c.Seat{k: seat}
	return room, nil
}

// The value receiver avoids sharing a ticket through a long-lived worker.
func (l NoticeRelay) DeliverBound(ctx context.Context, t devices.Ticket) (string, error) {
	key := c.Key{ID: t.Scope.Account, Generation: t.Scope.Generation}
	store := sessionStore{l.Reader.Environment, t}
	if !store.subject(l.Reader.Environment, key) || l.Authority.Store != nil || l.Authority.Environment != "" && l.Authority.Environment != l.Reader.Environment {
		return "", c.Denied
	}
	l.Authority = OfficialAccess{Environment: l.Reader.Environment, Store: store}
	return l.DeliverOne(ctx, t)
}

// Only for domain code holding D1 locks then current room membership. Never a
// general grant. Keep tx until the durable effect; outside it recheck again.
func CheckLease(ctx context.Context, tx *sql.Tx, svc admin.Service, v d.Scope, domain, reference string) error {
	if tx == nil || ctx.Err() != nil || !token.MatchString(reference) || !token.MatchString(v.Room.ID) || !token.MatchString(svc.Environment) {
		return c.Denied
	}
	switch domain {
	case "group":
		if v.Room.Kind != c.Group {
			return c.Denied
		}
	case "calls", "media", "sync":
	default:
		return c.Denied
	}
	t := v.Actor.Ticket
	k := v.Actor.Key()
	env := svc.Environment
	var group any
	name := ""
	if v.Room.Kind == c.Group {
		group = v.Room.ID
		name = v.Room.ID
	}
	store := sessionStore{env, t}
	if !store.subject(env, k) || v.AccountEpoch <= 0 || svc.DB == nil {
		return c.Denied
	}
	if svc.Authorize(ctx, tx, "activity", k, v.AccountEpoch, name) != nil {
		return c.Denied
	}
	current, issue, err := store.LockSession(ctx, tx, env, k, t.Scope.Device)
	if err != nil || issue != v.AccountEpoch {
		return c.Denied
	}
	v.Actor.Registry = current
	v.Actor.At = time.Now().UTC()
	if d.CheckRoom(ctx, tx, svc, v) != nil {
		return c.Denied
	}
	const q = `SELECT reference FROM authority.lease WHERE environment=$1 AND domain=$2 AND reference=$3
 AND account_id=$4 AND generation=$5 AND device_id=$6 AND device_epoch=$7 AND issued_epoch=$8
 AND room_id=$9 AND group_id IS NOT DISTINCT FROM $10::text AND revoked_at IS NULL
 AND valid_until>clock_timestamp() FOR SHARE`
	var exact string
	if tx.QueryRowContext(ctx, q, env, domain, reference, k.ID, k.Generation, t.Scope.Device, t.Epoch, issue, v.Room.ID, group).Scan(&exact) != nil || exact != reference || ctx.Err() != nil {
		return c.Denied
	}
	return nil
}
