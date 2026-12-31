package inbox

import (
	"bytes"
	"cmp"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/gob"
	"encoding/json"
	"io"
	"maps"
	"slices"
	"time"

	"ultratel.local/chat/internal/access"
	"ultratel.local/chat/internal/admin"
	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
	"ultratel.local/chat/internal/groups"
	"ultratel.local/chat/internal/identity"
	"ultratel.local/chat/internal/m3flow"
	"ultratel.local/chat/internal/m4flow"
	"ultratel.local/chat/internal/profile"
	"ultratel.local/chat/internal/rtc"
)

// CallAuthority is shared by the chat and restricted room pools on one
// private primary. It never opens a second transaction while resolving rights.
type CallAuthority struct {
	life       context.Context
	current    func() bool
	svc        admin.Service
	box        cipher.AEAD
	rows       *m4flow.NativeRows
	projection *m3flow.CallProjection
}

var _ CallSource = (*CallAuthority)(nil)

func NewCallAuthority(life context.Context, db *sql.DB, env string, key []byte, hold m4flow.HoldCallControl, current func() bool) (*CallAuthority, error) {
	if !token.MatchString(env) || len(key) != 32 || hold == nil || current == nil || !current() {
		return nil, c.Invalid
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, c.Unavailable
	}
	box, err := cipher.NewGCM(block)
	if err != nil {
		return nil, c.Unavailable
	}
	a := &CallAuthority{life: life, current: current, svc: admin.Service{DB: db, Environment: env}, box: box}
	a.rows, err = m4flow.NewNativeRows(life, db, env, key, a.lock, m4flow.NativeSupervisor{Hold: hold, Lock: a.controlSnapshot, Current: current})
	if err != nil {
		return nil, err
	}
	return a, nil
}
func (a *CallAuthority) Rows() *m4flow.NativeRows { return a.rows }

func (a *CallAuthority) live(ctx context.Context, tx *sql.Tx) bool {
	return a != nil && a.life != nil && tx != nil && ctx != nil && a.current != nil && a.current() && a.life.Err() == nil && ctx.Err() == nil
}

func (a *CallAuthority) aad(kind, id string, generation, v uint64) []byte {
	b, _ := json.Marshal([]any{"call-authority/v1", a.svc.Environment, kind, id, generation, v})
	return b
}
func (a *CallAuthority) encode(value any, aad []byte) ([]byte, error) {
	var b bytes.Buffer
	if gob.NewEncoder(&b).Encode(value) != nil || b.Len()+a.box.NonceSize()+a.box.Overhead() > 4<<20 {
		return nil, c.Invalid
	}
	defer clear(b.Bytes())
	nonce := make([]byte, a.box.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, c.Unavailable
	}
	return a.box.Seal(nonce, nonce, b.Bytes(), aad), nil
}
func (a *CallAuthority) decode(data, aad []byte, v any) bool {
	if len(data) > 4<<20 || len(data) < a.box.NonceSize()+a.box.Overhead() {
		return false
	}
	n := a.box.NonceSize()
	raw, err := a.box.Open(nil, data[:n], data[n:], aad)
	if err != nil {
		return false
	}
	defer clear(raw)
	d := gob.NewDecoder(bytes.NewReader(raw))
	return d.Decode(v) == nil && d.Decode(nil) == io.EOF
}
func callWrite(res sql.Result, err error) error {
	if err != nil || res == nil {
		return c.Unavailable
	}
	n, err := res.RowsAffected()
	if err != nil || n != 1 {
		return c.Stale
	}
	return nil
}

type callRoomData struct {
	Direct c.Room
	Group  groups.Group
}

// StoreRoom is for the trusted G1 writer, including closures. Never infer
// membership from the administrative label, a notice or a user request.
func (a *CallAuthority) StoreRoom(ctx context.Context, tx *sql.Tx, prior uint64, r c.Room, g groups.Group) error {
	if !a.live(ctx, tx) || a.projection != nil || !token.MatchString(r.ID) || r.Version == 0 || r.Version <= prior {
		return c.Invalid
	}
	var value callRoomData
	switch r.Kind {
	case c.Direct:
		if len(r.Members) != 2 || g.ID != "" {
			return c.Invalid
		}
		for k := range r.Members {
			if !token.MatchString(k.ID) || !k.Valid() {
				return c.Invalid
			}
		}
		value.Direct = r
	case c.Group:
		if g.ID != r.ID || g.Version != r.Version || !g.Closed && g.Room("", time.Now().UTC()).ID != r.ID {
			return c.Invalid
		}
		// Pending join requests are irrelevant to call rights.
		g.Pending = nil
		value.Group = g
	default:
		return c.Invalid
	}
	data, err := a.encode(value, a.aad(r.Kind, r.ID, 0, r.Version))
	if err != nil {
		return err
	}
	if prior == 0 {
		return callWrite(tx.ExecContext(ctx, `INSERT INTO authority.call_room(environment,id,version,kind,data) VALUES($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING`, a.svc.Environment, r.ID, r.Version, r.Kind, data))
	}
	return callWrite(tx.ExecContext(ctx, `UPDATE authority.call_room SET version=$3,data=$5 WHERE environment=$1 AND id=$2 AND kind=$4 AND version=$6`, a.svc.Environment, r.ID, r.Version, r.Kind, data, prior))
}

// StorePerson projects just call privacy, blocks, contacts and display name.
func (a *CallAuthority) StorePerson(ctx context.Context, tx *sql.Tx, prior uint64, p profile.Person) error {
	if !a.live(ctx, tx) || a.projection != nil || !p.Key.Valid() || !token.MatchString(p.Key.ID) || p.Version <= prior {
		return c.Invalid
	}
	v := profile.Person{Key: p.Key, Name: p.Name, Version: p.Version, Active: p.Active, Blocks: p.Blocks, Contacts: p.Contacts}
	if rule, ok := p.Rules[profile.Call]; ok {
		v.Rules = map[profile.Field]profile.Rule{profile.Call: rule}
	}
	data, err := a.encode(v, a.aad("person", p.Key.ID, p.Key.Generation, p.Version))
	if err != nil {
		return err
	}
	if prior == 0 {
		return callWrite(tx.ExecContext(ctx, `INSERT INTO authority.call_person(environment,account_id,generation,version,data)
 VALUES($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING`, a.svc.Environment, p.Key.ID, p.Key.Generation, p.Version, data))
	}
	return callWrite(tx.ExecContext(ctx, `UPDATE authority.call_person SET version=$4,data=$5
 WHERE environment=$1 AND account_id=$2 AND generation=$3 AND version=$6`, a.svc.Environment, p.Key.ID, p.Key.Generation, p.Version, data, prior))
}

// ObserveTransport requires a restricted RT writer transaction and real
// measurements. The chat and room readers cannot publish or refresh them.
func (a *CallAuthority) ObserveTransport(ctx context.Context, tx *sql.Tx, v uint64, at, end time.Time, caps rtc.Capabilities) error {
	if !a.live(ctx, tx) || v == 0 || at.IsZero() || !end.After(at) || end.Sub(at) > 20*time.Second {
		return c.Invalid
	}
	return callWrite(tx.ExecContext(ctx, `INSERT INTO authority.call_transport
 (environment,revision,observed_at,expires,protected,ready,relay,sfu,direct,approved,relay_only)
 SELECT $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11
 WHERE $3::timestamptz<=clock_timestamp() AND $4::timestamptz>clock_timestamp()
 ON CONFLICT(environment) DO UPDATE SET revision=EXCLUDED.revision,observed_at=EXCLUDED.observed_at,expires=EXCLUDED.expires,
 protected=EXCLUDED.protected,ready=EXCLUDED.ready,relay=EXCLUDED.relay,sfu=EXCLUDED.sfu,direct=EXCLUDED.direct,
 approved=EXCLUDED.approved,relay_only=EXCLUDED.relay_only
 WHERE authority.call_transport.revision<EXCLUDED.revision AND authority.call_transport.observed_at<=EXCLUDED.observed_at`,
		a.svc.Environment, v, at, end, caps.Protected, caps.Ready, caps.RelayAuthenticated, caps.SFU, caps.Direct, caps.PeerAddressApproved, caps.ForceRelay))
}

func (a *CallAuthority) LockRoom(ctx context.Context, tx *sql.Tx, k c.Key, id string) (c.Room, groups.Group, error) {
	var none c.Room
	var empty groups.Group
	if !a.live(ctx, tx) || !token.MatchString(id) || !k.Valid() {
		return none, empty, c.Denied
	}
	if a.projection != nil {
		room, group, err := a.projection.LockRoom(ctx, tx, k, id)
		if err != nil {
			return none, empty, err
		}
		if !a.live(ctx, tx) {
			return none, empty, c.Unavailable
		}
		return room, group, nil
	}
	var v uint64
	var kind string
	var data []byte
	var value callRoomData
	err := tx.QueryRowContext(ctx, `SELECT version,kind,data FROM authority.call_room
 WHERE environment=$1 AND id=$2 FOR SHARE`, a.svc.Environment, id).Scan(&v, &kind, &data)
	if err == sql.ErrNoRows {
		return none, empty, c.Denied
	}
	if err != nil || v == 0 || !a.decode(data, a.aad(kind, id, 0, v), &value) {
		return none, empty, c.Unavailable
	}
	r, g := value.Direct, value.Group
	switch kind {
	case c.Direct:
		if _, ok := r.Peer(k); !ok || g.ID != "" {
			return none, empty, c.Denied
		}
	case c.Group:
		r = g.Room("call", time.Now().UTC())
		var owner string
		var members int
		err = tx.QueryRowContext(ctx, `SELECT owner_id,members FROM d1.groups WHERE id=$1 AND status='active' FOR SHARE`, id).Scan(&owner, &members)
		if err == sql.ErrNoRows {
			return none, empty, c.Denied
		}
		if err != nil || members != len(g.Members) {
			return none, empty, c.Stale
		}
		for who, m := range g.Members {
			if m.Role == c.Owner && who.ID != owner {
				return none, empty, c.Stale
			}
		}
	default:
		return none, empty, c.Denied
	}
	if _, ok := r.Seat(k); !ok || r.ID != id || r.Version != v || r.Kind != kind || !a.live(ctx, tx) {
		return none, empty, c.Denied
	}
	return r, g, nil
}

func (a *CallAuthority) LockCall(ctx context.Context, tx *sql.Tx, k c.Key, device, room, id string) (rtc.Authority, rtc.Capabilities, error) {
	if !a.live(ctx, tx) {
		return rtc.Authority{}, rtc.Capabilities{}, c.Denied
	}
	actor, auth, caps, err := a.rows.LockLeg(ctx, tx, k, device, room, id)
	if err != nil || actor.Authorize() != nil || auth.Binding.Who != k || auth.Binding.Device != device || !a.live(ctx, tx) {
		return rtc.Authority{}, rtc.Capabilities{}, c.Denied
	}
	return auth, caps, nil
}

// Only an already held leg, verified ring or protected request may continue
// through a local screen lock. Never bypass PIN, remote or account fences.
func (a *CallAuthority) device(ctx context.Context, tx *sql.Tx, k c.Key, id, session string) (devices.Registry, time.Time, error) {
	var reg devices.Registry
	var d devices.Device
	var end time.Time
	var digest []byte
	var platform string
	var blocked sql.NullTime
	o := &reg.Owner
	err := tx.QueryRowContext(ctx, `SELECT p.account_id,p.generation,p.pin_epoch,p.revision,d.device_id,
 d.device_epoch,d.revision,d.session_digest,d.unlocked,d.failures,d.blocked_until,d.platform,d.valid_until
 FROM authority.principal p
 JOIN authority.device d USING(environment,account_id,generation)
 JOIN d1.accounts a ON a.id=p.account_id AND a.generation=p.generation
 WHERE p.environment=$1 AND p.account_id=$2 AND p.generation=$3 AND d.device_id=$4
 AND a.status='active' AND d.issued_epoch=a.epoch AND d.pin_epoch=p.pin_epoch
 AND NOT d.revoked AND NOT d.remote_locked AND d.valid_until>clock_timestamp()
 AND (d.blocked_until IS NULL OR d.blocked_until<=clock_timestamp())
 AND NOT EXISTS(SELECT FROM authority.retired x WHERE (x.environment,x.account_id,x.generation)=(p.environment,p.account_id,p.generation))
 FOR SHARE OF a,p,d`, a.svc.Environment, k.ID, k.Generation, id).Scan(&o.ID, &o.Generation, &o.PinEpoch, &o.Revision, &d.ID, &d.Epoch, &d.Revision, &digest, &d.Unlocked, &d.Attempts.Failures, &blocked, &platform, &end)
	hash := sha256.Sum256([]byte(session))
	if err != nil || session == "" || subtle.ConstantTimeCompare(digest, hash[:]) != 1 || o.Revision == 0 || d.Revision == 0 {
		return devices.Registry{}, time.Time{}, c.Denied
	}
	d.Info.Platform = identity.Platform(platform)
	if !d.Info.Platform.Mobile() && !d.Info.Platform.Desktop() {
		return devices.Registry{}, time.Time{}, c.Denied
	}
	d.Session = session
	d.Attempts.Account, d.Attempts.Generation, d.Attempts.Device = k.ID, k.Generation, id
	if blocked.Valid {
		d.Attempts.Until = blocked.Time.UTC()
	}
	reg.Machines = map[string]devices.Device{id: d}
	if reg.State(id).Block(time.Now().UTC()) != access.Open {
		return devices.Registry{}, time.Time{}, c.Denied
	}
	return reg, end, nil
}

func (a *CallAuthority) person(ctx context.Context, tx *sql.Tx, k c.Key) (profile.Person, error) {
	if a.projection != nil {
		if !a.live(ctx, tx) {
			return profile.Person{}, c.Unavailable
		}
		p, err := a.projection.Person(ctx, tx, k)
		if !a.live(ctx, tx) {
			return profile.Person{}, c.Unavailable
		}
		return p, err
	}
	var p profile.Person
	var v uint64
	var data []byte
	err := tx.QueryRowContext(ctx, `SELECT p.version,p.data FROM authority.call_person p
 JOIN d1.accounts a ON a.id=p.account_id AND a.generation=p.generation
 WHERE p.environment=$1 AND p.account_id=$2 AND p.generation=$3 AND a.status='active'
 AND NOT EXISTS(SELECT FROM authority.retired x WHERE (x.environment,x.account_id,x.generation)=(p.environment,p.account_id,p.generation))
 FOR SHARE OF p,a`, a.svc.Environment, k.ID, k.Generation).Scan(&v, &data)
	if err == sql.ErrNoRows {
		return p, c.Denied
	}
	if err != nil || !a.decode(data, a.aad("person", k.ID, k.Generation, v), &p) || p.Key != k || p.Version != v {
		return profile.Person{}, c.Unavailable
	}
	if !p.Active {
		// A valid sealed inactive person still names the precise subject
		// for revocation. Ordinary consumers retain the denial.
		return profile.Person{Key: k}, c.Denied
	}
	return p, nil
}

func (a *CallAuthority) lock(ctx context.Context, tx *sql.Tx, t devices.Ticket, in m4flow.Input, s m4flow.Snapshot) (m4flow.Snapshot, error) {
	var zero m4flow.Snapshot
	who := in.Cmd.Actor
	env := a.svc.Environment
	store := sessionStore{env, t}
	if !a.live(ctx, tx) || !store.subject(env, who) {
		return zero, c.Denied
	}
	var cap []byte
	var epoch int64
	if tx.QueryRowContext(ctx, `SELECT settings->'ttl'->'call' FROM d1.control
 WHERE singleton AND environment=$1 FOR UPDATE`, env).Scan(&cap) != nil || json.Unmarshal(cap, &s.Cap) != nil ||
		tx.QueryRowContext(ctx, `SELECT epoch FROM d1.accounts WHERE id=$1 AND generation=$2 AND status='active' FOR SHARE`, who.ID, who.Generation).Scan(&epoch) != nil ||
		a.svc.Authorize(ctx, tx, "activity", who, epoch, "") != nil {
		return zero, c.Denied
	}
	op := in.Cmd.Kind
	release := op == "revokeCallGrant" || op == "leaveCallRoom" || op == "endCall"
	protected := release || op == "issueCallGrant" || op == "reportMedia" || op == "signalCall" || op == "declineCall" || op == "nativeControl" || op == "nativeTransport"
	s.Chats = make(map[string]c.Room)
	s.Groups = make(map[string]groups.Group)
	s.Labels = make(map[string]string)
	s.Registry = make(map[c.Key]devices.Registry)
	s.Directory.People = make(map[c.Key]profile.Person)

	loadRoom := func(id string) error {
		if s.Chats[id].ID != "" || s.Groups[id].ID != "" {
			return nil
		}
		room, g, err := a.LockRoom(ctx, tx, who, id)
		if err != nil {
			return err
		}
		if room.Kind == c.Group {
			s.Groups[id] = g
		} else {
			s.Chats[id] = room
		}
		return nil
	}
	x := s.Active[in.Call]
	if in.Room != "" {
		if err := loadRoom(in.Room); err != nil {
			return zero, err
		}
	}
	if x.ID != "" && !release {
		if err := loadRoom(x.Room); err != nil {
			return zero, err
		}
	}
	if g := s.Groups[x.Room]; g.ID != "" && !g.Can(who, "call", c.Key{}, time.Now().UTC()) {
		return zero, c.Denied
	}
	reg, end, err := a.device(ctx, tx, who, t.Scope.Device, t.Session)
	if err != nil || !reg.Current(t) {
		return zero, c.Denied
	}
	if !protected {
		current, issued, err := store.LockSession(ctx, tx, env, who, t.Scope.Device)
		if err != nil || issued != epoch || !current.Authorize(t, time.Now().UTC()) {
			return zero, c.Denied
		}
		reg = current
	}
	s.Registry[who] = reg
	s.Actor = c.Actor{Ticket: t, Registry: reg}
	loadPerson := func(k c.Key) error {
		if s.Directory.Live(k) {
			return nil
		}
		p, err := a.person(ctx, tx, k)
		if err != nil {
			return err
		}
		s.Directory.People[k] = p
		return nil
	}
	if err = loadPerson(who); err != nil {
		return zero, err
	}
	for _, k := range in.People {
		if err = loadPerson(k); err != nil {
			return zero, err
		}
	}
	if in.Target.Valid() {
		if err = loadPerson(in.Target); err != nil {
			return zero, err
		}
	}
	for _, r := range s.Chats {
		peer, ok := r.Peer(who)
		if !ok || loadPerson(peer) != nil {
			return zero, c.Denied
		}
	}
	if !release {
		for k, l := range x.Legs {
			if k != who || l.Link.Device != t.Scope.Device {
				other, until, err := a.device(ctx, tx, k, l.Link.Device, l.Link.Session)
				if err != nil {
					return zero, c.Denied
				}
				s.Registry[k] = other
				if until.Before(end) {
					end = until
				}
			}
			if !l.Link.Current(s.Registry[k], time.Now().UTC()) || loadPerson(k) != nil {
				return zero, c.Denied
			}
			if x.Group && !s.Groups[x.Room].Can(k, "call", c.Key{}, time.Now().UTC()) {
				return zero, c.Denied
			}
		}
		if invite, ok := x.Invites[who]; ok {
			if err = loadPerson(invite.From); err != nil {
				return zero, err
			}
		}
	}
	if op == "callHistory" || op == "deleteCallHistory" {
		for id, e := range s.Entries {
			if !e.Audience[who] || e.Hidden[who] {
				continue
			}
			if err = loadRoom(e.Room); err == c.Denied {
				continue
			} else if err != nil {
				return zero, err
			}
			if g := s.Groups[e.Room]; g.ID != "" {
				var label string
				if tx.QueryRowContext(ctx, `SELECT label FROM d1.groups WHERE id=$1 AND status='active' FOR SHARE`, g.ID).Scan(&label) != nil {
					return zero, c.Denied
				}
				s.Labels[id] = label
			} else if peer, ok := s.Chats[e.Room].Peer(who); ok {
				if err = loadPerson(peer); err != nil && err != c.Denied {
					return zero, err
				}
				if !s.Directory.Blocked(who, peer) {
					s.Labels[id] = s.Directory.People[peer].Name
				}
			}
		}
	}
	caps := &s.Capabilities
	var expires time.Time
	err = tx.QueryRowContext(ctx, `SELECT protected,ready,relay,sfu,direct,approved,relay_only,expires
 FROM authority.call_transport WHERE environment=$1 AND observed_at<=clock_timestamp()
 AND expires>clock_timestamp() FOR SHARE`, env).Scan(&caps.Protected, &caps.Ready, &caps.RelayAuthenticated, &caps.SFU, &caps.Direct, &caps.PeerAddressApproved, &caps.ForceRelay, &expires)
	if err != nil && err != sql.ErrNoRows {
		return zero, c.Unavailable
	}
	var at time.Time
	if tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&at) != nil || at.IsZero() || !at.Before(end) || !a.live(ctx, tx) {
		return zero, c.Denied
	}
	s.Actor.At = at.UTC()
	s.Ready = caps.Protected && caps.Ready && expires.After(at)
	if !s.Ready {
		s.Capabilities = rtc.Capabilities{}
	}
	if !protected && s.Actor.Authorize() != nil {
		return zero, c.Denied
	}
	return s, nil
}

// A maintenance sweep must distinguish a confirmed revocation from a
// missing projection or SQL error. Only an authenticated negative result
// can make a live participant ineligible. No network or second primary.
func (a *CallAuthority) controlPerson(ctx context.Context, tx *sql.Tx, k c.Key, suspended bool) (profile.Person, error) {
	inactive := profile.Person{Key: k}
	if !k.Valid() || !token.MatchString(k.ID) {
		return inactive, c.Invalid
	}
	var status string
	var retired bool
	const row = `SELECT (SELECT a.status FROM d1.accounts a WHERE a.id=$2 AND a.generation=$3 FOR SHARE),
 EXISTS(SELECT FROM authority.retired x WHERE x.environment=$1 AND x.account_id=$2 AND x.generation=$3 FOR SHARE)`
	var state sql.NullString
	if tx.QueryRowContext(ctx, row, a.svc.Environment, k.ID, k.Generation).Scan(&state, &retired) != nil {
		return inactive, c.Unavailable
	}
	status = state.String
	if retired || status == "terminated" || status == "locked" {
		return inactive, nil
	}
	if !state.Valid {
		return inactive, c.Unavailable
	}
	if status != "active" {
		return inactive, c.Stale
	}
	if suspended {
		return inactive, nil
	}
	p, err := a.person(ctx, tx, k)
	if err == c.Denied && p.Key == k && !p.Active {
		return inactive, nil
	}
	return p, err
}

func (a *CallAuthority) controlDevice(ctx context.Context, tx *sql.Tx, b rtc.Binding) (devices.Registry, error) {
	var none devices.Registry
	if !b.Who.Valid() || !token.MatchString(b.Device) || b.Generation == 0 || b.Session == "" {
		return none, c.Invalid
	}
	hash := sha256.Sum256([]byte(b.Session))
	var eligible bool
	const row = `SELECT NOT d.revoked AND NOT d.remote_locked AND d.pin_epoch=p.pin_epoch AND d.pin_epoch=$5
 AND d.issued_epoch=a.epoch AND a.status='active' AND d.session_digest IS NOT DISTINCT FROM $6::bytea
 AND isfinite(d.valid_until) AND d.valid_until>clock_timestamp()
 AND (d.blocked_until IS NULL OR d.blocked_until<=clock_timestamp())
 FROM authority.device d JOIN authority.principal p USING(environment,account_id,generation)
 JOIN d1.accounts a ON a.id=p.account_id AND a.generation=p.generation
 WHERE d.environment=$1 AND d.account_id=$2 AND d.generation=$3 AND d.device_id=$4 FOR SHARE OF a,p,d`
	if tx.QueryRowContext(ctx, row, a.svc.Environment, b.Who.ID, b.Who.Generation, b.Device, b.Generation, hash[:]).Scan(&eligible) != nil {
		return none, c.Unavailable
	}
	if !eligible {
		return none, nil
	}
	reg, _, err := a.device(ctx, tx, b.Who, b.Device, b.Session)
	return reg, err
}

// Caller membership is intentionally not a prerequisite for cleanup. A
// departed member or closed group must still trigger exact seat fences.
func (a *CallAuthority) controlRoom(ctx context.Context, tx *sql.Tx, id string, group bool, s *m4flow.Snapshot) error {
	if !token.MatchString(id) {
		return c.Invalid
	}
	if _, ok := s.Groups[id]; ok {
		if !group {
			return c.Stale
		}
		return nil
	}
	if _, ok := s.Chats[id]; ok {
		if group {
			return c.Stale
		}
		return nil
	}
	if a.projection != nil {
		if !a.live(ctx, tx) {
			return c.Unavailable
		}
		room, g, err := a.projection.ControlRoom(ctx, tx, id, group)
		if err != nil {
			return err
		}
		if !a.live(ctx, tx) {
			return c.Unavailable
		}
		if group {
			s.Groups[id] = g
		} else {
			s.Chats[id] = room
		}
		return nil
	}
	var v uint64
	var kind string
	var data []byte
	var value callRoomData
	if tx.QueryRowContext(ctx, `SELECT version,kind,data FROM authority.call_room
 WHERE environment=$1 AND id=$2 FOR SHARE`, a.svc.Environment, id).Scan(&v, &kind, &data) != nil ||
		v == 0 || !a.decode(data, a.aad(kind, id, 0, v), &value) {
		return c.Unavailable
	}
	if !group {
		r := value.Direct
		if kind != c.Direct || r.Kind != kind || r.ID != id || r.Version != v || len(r.Members) != 2 || value.Group.ID != "" {
			return c.Stale
		}
		s.Chats[id] = r
		return nil
	}
	g := value.Group
	if kind != c.Group || g.ID != id || g.Version != v || value.Direct.ID != "" {
		return c.Stale
	}
	if !g.Closed {
		var status, owner string
		var members int
		if tx.QueryRowContext(ctx, `SELECT status,owner_id,members FROM d1.groups WHERE id=$1 FOR SHARE`, id).Scan(&status, &owner, &members) != nil {
			return c.Unavailable
		}
		if members != len(g.Members) || g.Room("call", s.Actor.At).ID != id {
			return c.Stale
		}
		for k, m := range g.Members {
			if m.Role == c.Owner && k.ID != owner {
				return c.Stale
			}
		}
		if status == "locked" {
			g.Closed = true
		} else if status != "active" {
			return c.Stale
		}
	}
	s.Groups[id] = g
	return nil
}

func (a *CallAuthority) controlSnapshot(ctx context.Context, tx *sql.Tx, op m4flow.CallControl, s m4flow.Snapshot) (m4flow.Snapshot, error) {
	var zero m4flow.Snapshot
	if !a.live(ctx, tx) || op.Environment != a.svc.Environment || op.At != s.Actor.At {
		return zero, c.Denied
	}
	var cap []byte
	var maintenance string
	const policy = `SELECT settings->'ttl'->'call',settings->>'maintenance' FROM d1.control
 WHERE environment=$1 AND revision=$2 AND singleton FOR SHARE`
	if tx.QueryRowContext(ctx, policy, op.Environment, op.PolicyRevision).Scan(&cap, &maintenance) != nil || json.Unmarshal(cap, &s.Cap) != nil {
		return zero, c.Unavailable
	}
	if maintenance != "none" && maintenance != "all" && maintenance != "login" && maintenance != "registration" {
		return zero, c.Stale
	}
	people := map[c.Key]bool{}
	links := map[c.Key]rtc.Binding{}
	for _, x := range s.Active {
		if !x.Group {
			people[x.Host], people[x.Peer] = true, true
		}
		for k, l := range x.Legs {
			people[k] = true
			links[k] = l.Link
		}
		for k, i := range x.Invites {
			people[k], people[i.From] = true, true
		}
	}
	s.Registry = make(map[c.Key]devices.Registry)
	s.Directory.People = make(map[c.Key]profile.Person)
	s.Chats = make(map[string]c.Room)
	s.Groups = make(map[string]groups.Group)
	keys := slices.SortedFunc(maps.Keys(people), func(l, r c.Key) int {
		if n := cmp.Compare(l.ID, r.ID); n != 0 {
			return n
		}
		return cmp.Compare(l.Generation, r.Generation)
	})
	for _, k := range keys {
		p, err := a.controlPerson(ctx, tx, k, maintenance == "all")
		if err != nil {
			return zero, err
		}
		s.Directory.People[k] = p
		if b, ok := links[k]; ok {
			var reg devices.Registry
			if p.Active {
				reg, err = a.controlDevice(ctx, tx, b)
				if err != nil {
					return zero, err
				}
			}
			s.Registry[k] = reg
		}
	}
	for _, id := range slices.Sorted(maps.Keys(s.Active)) {
		x := s.Active[id]
		if err := a.controlRoom(ctx, tx, x.Room, x.Group, &s); err != nil {
			return zero, err
		}
	}
	if op.Command.Kind == m4flow.LostCall {
		b := op.Lost
		reg := s.Registry[b.Who]
		d := reg.Machines[b.Device]
		var now time.Time
		if tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now) != nil || now.Before(op.At) ||
			!b.Current(reg, now) || !now.Before(s.Active[b.Call].Legs[b.Who].Lease) {
			return zero, c.Stale
		}
		for k, leg := range s.Active[b.Call].Legs {
			if !now.Before(leg.Lease) || !leg.Link.Current(s.Registry[k], now) {
				return zero, c.Stale
			}
		}
		s.Actor = c.Actor{At: op.At, Registry: reg, Ticket: devices.Ticket{Scope: reg.Scope(b.Device), Epoch: d.Epoch, Session: d.Session}}
	}
	if !a.live(ctx, tx) {
		return zero, c.Unavailable
	}
	return s, nil
}
