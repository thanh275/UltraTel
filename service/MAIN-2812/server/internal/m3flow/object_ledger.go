package m3flow

import (
	"bytes"
	"context"
	"database/sql"
	"time"

	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
	"ultratel.local/chat/internal/media"
	"ultratel.local/chat/internal/profile"
	"ultratel.local/chat/internal/quota"
	s "ultratel.local/chat/internal/storage"
)

// ObjectManifest comes exclusively from the private immutable layout lease.
// Digests contains the ordered 32-byte digests without URLs or bucket keys.
type ObjectManifest struct {
	Bucket, Object, Upload, Version, Namespace string
	Cipher, Chunk                              int64
	Digests                                    []byte
}

func (m ObjectManifest) valid() bool {
	if !transferClean(m.Bucket) || !transferClean(m.Object) || !transferClean(m.Upload) || !transferClean(m.Version) ||
		m.Object == "*" || m.Upload == "*" || m.Version == "*" || !roomIndexPattern.MatchString(m.Namespace) ||
		m.Cipher < 1 || m.Cipher > roomLimit || m.Chunk < 1 || m.Chunk > roomLimit || len(m.Digests) < 32 || len(m.Digests) > 320000 ||
		int64(len(m.Digests)) != 32*(1+(m.Cipher-1)/m.Chunk) {
		return false
	}
	for i := 0; i < len(m.Digests); i += 32 {
		if [32]byte(m.Digests[i:i+32]) == ([32]byte{}) {
			return false
		}
	}
	return true
}

type uploadPlan struct {
	Command     c.Command
	Request     TransferRequest
	Object      s.Object
	Manifest    ObjectManifest
	RoomVersion uint64
	Hold        quota.Hold
}
type uploadState struct {
	uploadPlan
	Step                         uint64
	Started, Finished, Published string
}

func (v *SQLObjects) ObjectFor(ctx context.Context, t devices.Ticket, reservation string) (string, error) {
	if !transferClean(reservation) {
		return "", c.Invalid
	}
	var id string
	err := v.within(ctx, t, func(tx *sql.Tx, a c.Actor) (time.Time, error) {
		h, err := (quota.Ledger{Ctx: ctx, Tx: tx, Environment: v.rooms.Environment}).ReadHold(a, reservation)
		if err != nil || !transferClean(h.Object) {
			return time.Time{}, c.Denied
		}
		id = h.Object
		return h.Until, nil
	})
	if err != nil {
		return "", err
	}
	return id, nil
}

func (v *SQLObjects) balance(ctx context.Context, tx *sql.Tx, a c.Actor, id string) (media.Context, error) {
	var st media.Context
	p, err := v.rooms.limits(ctx, tx, a.Key())
	if err != nil {
		return st, err
	}
	book, err := (quota.Ledger{Ctx: ctx, Tx: tx, Environment: v.rooms.Environment}).Lock(a)
	if err != nil {
		return st, err
	}
	h, ok := book.Holds[id]
	if !ok || h.Owner != a.Key() || h.ID != id || !h.Until.After(a.At) || book.Owner != a.Key() || book.Version == 0 || book.Version > roomLimit {
		return st, c.Denied
	}
	if _, err = book.Usage(a, p); err != nil {
		return st, err
	}
	st.Hold, st.Balance, st.Policy = h, book, p
	return st, nil
}

func (v *SQLObjects) destination(ctx context.Context, tx *sql.Tx, a c.Actor, st *media.Context, id string) error {
	room, err := v.rooms.LockContent(ctx, tx, a, id, st.Object.Kind)
	if err != nil {
		return err
	}
	st.Zone = v.reads.Zone
	st.Room, st.Directory, st.Members, st.Chat = room.Room, room.Directory, room.Group, room.Policy
	st.Route, st.Restarted = room.Route, room.Route != nil
	if st.Room.Kind == c.Direct {
		peer, ok := st.Room.Peer(a.Key())
		if !ok || !st.Directory.ResolvePolicy(peer, a.Key(), profile.Message) {
			return c.Denied
		}
		st.Destination = peer
	}
	if !st.Room.Members[a.Key()].MaySend || st.Room.Kind == c.Official {
		return c.Denied
	}
	return nil
}

func (v *SQLObjects) pending(ctx context.Context, tx *sql.Tx, a c.Actor, p uploadPlan) (media.Context, error) {
	st, err := v.balance(ctx, tx, a, p.Object.Hold)
	if err != nil {
		return media.Context{}, err
	}
	if st.Hold != p.Hold {
		return media.Context{}, c.Stale
	}
	st.Object = p.Object
	if err = v.destination(ctx, tx, a, &st, p.Object.Room); err != nil {
		return media.Context{}, err
	}
	if st.Room.Version != p.RoomVersion || st.Object.Zone != v.reads.Zone {
		return media.Context{}, c.Stale
	}
	if _, err = media.Start(a, st); err != nil {
		return media.Context{}, err
	}
	return st, nil
}

// StageUpload is an issuer operation. The command is pinned before the
// device may begin. A new reservation cannot replace a prior physical plan.
func (v *SQLObjects) StageUpload(ctx context.Context, t devices.Ticket, key string, r TransferRequest, m ObjectManifest) error {
	cmd, err := r.Command(t, key)
	if err != nil || r.Op != "beginObject" || !m.valid() || m.Object != r.Object || m.Cipher != r.CipherBytes || len(m.Digests) != 32*r.Parts {
		return c.Invalid
	}
	m.Digests = bytes.Clone(m.Digests)
	return v.within(ctx, t, func(tx *sql.Tx, a c.Actor) (time.Time, error) {
		var zero time.Time
		st, err := v.balance(ctx, tx, a, r.Reservation)
		if err != nil {
			return zero, err
		}
		expires := st.Hold.Until.UTC().Truncate(time.Microsecond)
		st.Object = s.Object{ID: m.Object, Zone: v.reads.Zone, Room: r.Room, Owner: a.Key(), Kind: r.Kind, Hold: r.Reservation,
			Upload: m.Upload, Plain: r.Bytes, Cipher: m.Cipher, Chunk: m.Chunk, Parts: r.Parts, Expires: expires}
		if err = v.destination(ctx, tx, a, &st, r.Room); err != nil {
			return zero, err
		}
		if _, err = media.Start(a, st); err != nil {
			return zero, err
		}
		if !r.matches(a, UploadState{Media: st}) {
			return zero, c.Stale
		}
		p := uploadPlan{cmd, r, st.Object, m, st.Room.Version, st.Hold}
		scope, err := readScopeHash(t)
		if err != nil {
			return zero, err
		}
		sealed, err := v.protect(ctx, v.aad("upload", m.Object, scope), p)
		if err != nil {
			return zero, err
		}
		err = roomExec(ctx, tx, `INSERT INTO authority.object_upload
 (environment,zone,object_id,upload_id,namespace,scope_hash,sealed)
 SELECT $1,$2,$3,$4,$5,$6,$7 WHERE NOT EXISTS
 (SELECT 1 FROM authority.finished_object WHERE environment=$1 AND zone=$2 AND object_id=$3)`,
			v.rooms.Environment, v.reads.Zone, m.Object, m.Upload, m.Namespace, scope, sealed)
		return expires, err
	})
}

func (v *SQLObjects) decodePlan(ctx context.Context, id, upload, namespace string, scope, sealed []byte) (uploadPlan, error) {
	var p uploadPlan
	if len(scope) != 32 || v.reveal(ctx, v.aad("upload", id, scope), sealed, &p) != nil {
		return uploadPlan{}, c.Denied
	}
	m, o := p.Manifest, p.Object
	if !m.valid() || m.Object != id || m.Upload != upload || m.Namespace != namespace || o.ID != id || o.Zone != v.reads.Zone ||
		o.Upload != upload || o.Cipher != m.Cipher || o.Chunk != m.Chunk || o.Parts*32 != len(m.Digests) ||
		o.Ready || o.Deleted || o.Fenced || o.Version != "" || o.Expires.IsZero() || p.RoomVersion == 0 {
		return uploadPlan{}, c.Stale
	}
	return p, nil
}

// Manifest is restricted to the in-process private storage adapter. It
// confers no access to data. Independent R2 lease checks remain mandatory.
func (v *SQLObjects) Manifest(ctx context.Context, id string) (ObjectManifest, error) {
	var upload, namespace string
	var scope, sealed []byte
	if !v.active(ctx) || !transferClean(id) || v.rooms.DB.QueryRowContext(ctx, `SELECT upload_id,namespace,scope_hash,sealed
 FROM authority.object_upload WHERE environment=$1 AND zone=$2 AND object_id=$3`,
		v.rooms.Environment, v.reads.Zone, id).Scan(&upload, &namespace, &scope, &sealed) != nil {
		return ObjectManifest{}, c.Denied
	}
	p, err := v.decodePlan(ctx, id, upload, namespace, scope, sealed)
	if err != nil {
		return ObjectManifest{}, err
	}
	return p.Manifest, nil
}

func (v *SQLObjects) upload(ctx context.Context, tx *sql.Tx, a c.Actor, id string) (uploadState, error) {
	var u uploadState
	scope, err := readScopeHash(a.Ticket)
	if err != nil {
		return u, err
	}
	var upload, namespace string
	var sealed []byte
	err = tx.QueryRowContext(ctx, `SELECT upload_id,namespace,sealed,step,COALESCE(started,''),COALESCE(finished,''),COALESCE(published,'')
 FROM authority.object_upload WHERE environment=$1 AND zone=$2 AND object_id=$3 AND scope_hash=$4 FOR UPDATE`,
		v.rooms.Environment, v.reads.Zone, id, scope).Scan(&upload, &namespace, &sealed, &u.Step, &u.Started, &u.Finished, &u.Published)
	if err != nil {
		return uploadState{}, c.Denied
	}
	u.uploadPlan, err = v.decodePlan(ctx, id, upload, namespace, scope, sealed)
	cmd, e := u.Request.Command(a.Ticket, u.Command.ID)
	if err != nil || e != nil || cmd != u.Command || cmd.Kind != "beginObject" || cmd.Resource != id || u.Object.Owner != a.Key() ||
		(u.Started == "") != (u.Step == 0) || u.Step > roomLimit {
		return uploadState{}, c.Stale
	}
	return u, nil
}
