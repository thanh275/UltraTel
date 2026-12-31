package chatcore

import (
	"errors"
	"time"
	"ultratel.local/chat/internal/devices"
	"context"
	"database/sql"
	"crypto/rand"
	"encoding/hex"
	"strconv"
	"strings"
)

var (
	Denied      = errors.New("not available to this viewer")
	Stale       = errors.New("stale revision or scope")
	Invalid     = errors.New("invalid input")
	Unavailable = errors.New("missing trusted adapter")
)

// Subject keys never come from a phone number or a client-selected generation.
type Key struct {
	ID         string
	Generation uint64
}

func (k Key) Valid() bool { return k.ID != "" && k.Generation > 0 }

type Actor struct {
	Registry devices.Registry
	Ticket   devices.Ticket
	At       time.Time
}

func (a Actor) Key() Key { return Key{a.Ticket.Scope.Account, a.Ticket.Scope.Generation} }
func (a Actor) Authorize() error {
	if a.At.IsZero() || !a.Registry.Authorize(a.Ticket, a.At) || !a.Key().Valid() {
		return Denied
	}
	return nil
}

const (
	Direct   = "direct"
	Group    = "group"
	Saved    = "saved"
	Official = "official"
	Owner    = "owner"
	Deputy   = "deputy"
	Member   = "member"
)

type Seat struct {
	Role                                  string
	Active, MaySend                       bool
	HistoryFloor, ClearedThrough, Cutover uint64
}
type Room struct {
	ID, Kind string
	Version  uint64
	Members  map[Key]Seat
}

func (r Room) Seat(k Key) (Seat, bool) {
	s, ok := r.Members[k]
	if !ok || !s.Active || !k.Valid() || r.ID == "" || r.Version == 0 {
		return Seat{}, false
	}
	switch r.Kind {
	case Direct:
		if len(r.Members) != 2 {
			return Seat{}, false
		}
	case Group:
		if s.Role != Owner && s.Role != Deputy && s.Role != Member {
			return Seat{}, false
		}
	case Saved, Official:
		if len(r.Members) != 1 {
			return Seat{}, false
		}
	default:
		return Seat{}, false
	}
	return s, true
}
func (r Room) Check(a Actor) error {
	if a.Authorize() != nil {
		return Denied
	}
	if _, ok := r.Seat(a.Key()); !ok {
		return Denied
	}
	return nil
}
func (r Room) CanSee(k Key, seq uint64) bool {
	s, ok := r.Seat(k)
	return ok && seq > 0 && seq >= s.HistoryFloor && seq > s.ClearedThrough && seq > s.Cutover
}
func (r Room) Peer(k Key) (Key, bool) {
	if _, ok := r.Seat(k); !ok || r.Kind != Direct {
		return Key{}, false
	}
	for p := range r.Members {
		if p != k {
			_, ok := r.Seat(p)
			return p, ok
		}
	}
	return Key{}, false
}
func Next(n uint64) (uint64, error) {
	if n == ^uint64(0) {
		return n, Stale
	}
	return n + 1, nil
}

// Payloads are OPAQUE adapter handles. No fallback to server plaintext.
type Sealed struct {
	Ref, Purpose, Room string
	Author             Key
	Version            uint64
}

func (s Sealed) Bound(k Key, room, purpose string) bool {
	return k.Valid() && s.Author == k && s.Room == room && s.Purpose == purpose && s.Ref != "" && s.Version != 0
}

type Change struct {
	Kind, Room, Subject, Scope string
	Audience                   Key
	Revision                   uint64
}
type Command struct {
	Actor                              Key
	ID, Kind, Resource, ContentBinding string
}
type Receipt struct {
	Command          Command
	EventID, Subject string
	Seq, Revision    uint64
	At               time.Time
}

// Atom must serialize by (actor, operation ID), use trusted canonical request binding,
// load CURRENT authority in the same transaction, and roll back every write on error.
type Atom interface {
	Within(Key, string, func(Transaction) error) error
}
type Transaction interface {
	Context(devices.Ticket) (Actor, error)
	Previous() (Receipt, bool, error)
	Record(Receipt, []Change) error
}
type Mutation func(Transaction, Actor) (Receipt, []Change, error)

func CommitOnce(store Atom, t devices.Ticket, c Command, change Mutation) (Receipt, error) {
	if store == nil || change == nil {
		return Receipt{}, Unavailable
	}
	if !c.Actor.Valid() || c.ID == "" || c.Kind == "" || c.Resource == "" || c.ContentBinding == "" {
		return Receipt{}, Invalid
	}
	var result Receipt
	err := store.Within(c.Actor, c.ID, func(tx Transaction) error {
		a, e := tx.Context(t)
		if e != nil || a.Ticket != t || a.Authorize() != nil || a.Key() != c.Actor {
			return Denied
		}
		prior, found, e := tx.Previous()
		if e != nil {
			return e
		}
		if found {
			if prior.Command != c || prior.EventID == "" {
				return Stale
			}
			// A duplicate send must return the original complete result or fail
			// closed. Never fall through to Allocate/StoreSend on a damaged row.
			if c.Kind == "sendMessage" && (prior.Subject == "" || prior.Seq == 0 ||
				prior.Revision == 0 || prior.At.IsZero()) {
				return Stale
			}
			result = prior
			return nil
		}
		r, changes, e := change(tx, a)
		if e != nil {
			return e
		}
		if r.EventID == "" || r.Subject == "" || r.Revision == 0 || len(changes) == 0 {
			return Invalid
		}
		r.Command = c
		r.At = a.At
		for _, v := range changes {
			if v.Kind == "" || v.Subject == "" || v.Revision == 0 {
				return Invalid
			}
		}
		if e = tx.Record(r, changes); e != nil {
			return e
		}
		result = r
		return nil
	})
	if err != nil {
		return Receipt{}, err
	}
	if result.EventID == "" {
		return Receipt{}, Unavailable
	}
	return result, nil
}

// Offline DDL, applied by the database owner, never by a request or at import.
// A role may not delete an operation on timeout: replay must outlive a session.
const M2JournalDDL = `
CREATE SCHEMA m2;
CREATE TABLE m2.operations (
  owner_id text NOT NULL, generation bigint NOT NULL CHECK(generation>0),
  operation_id text NOT NULL, kind text NOT NULL, resource text NOT NULL,
  binding text NOT NULL, event_id text NOT NULL UNIQUE, subject text NOT NULL,
  item_seq bigint NOT NULL CHECK(item_seq>=0), revision bigint NOT NULL CHECK(revision>0),
  committed_at timestamptz NOT NULL,
  PRIMARY KEY(owner_id,generation,operation_id));
CREATE TABLE m2.streams (
  owner_id text NOT NULL, generation bigint NOT NULL CHECK(generation>0),
  through bigint NOT NULL CHECK(through>=0), PRIMARY KEY(owner_id,generation));
CREATE TABLE m2.changes (
  owner_id text NOT NULL, generation bigint NOT NULL, seq bigint NOT NULL CHECK(seq>0),
  event_id text NOT NULL UNIQUE, source_event text NOT NULL REFERENCES m2.operations(event_id),
  kind text NOT NULL, room text NOT NULL, subject text NOT NULL, revision bigint NOT NULL,
  message_seq bigint NOT NULL, PRIMARY KEY(owner_id,generation,seq),
  FOREIGN KEY(owner_id,generation) REFERENCES m2.streams(owner_id,generation));
CREATE TABLE m2.cursors (
  token text NOT NULL PRIMARY KEY, owner_id text NOT NULL, generation bigint NOT NULL,
  scope_digest text NOT NULL, through bigint NOT NULL CHECK(through>=0),
  expires timestamptz NOT NULL, UNIQUE(owner_id,generation,scope_digest,through));`

// Registry and all domain state must come from this transaction. Lock the
// session, device and generation until commit; never hydrate them from a DTO.
type M2Access interface {
	LockActor(context.Context, *sql.Tx, devices.Ticket) (Actor, error)
	ReplayAllowed(context.Context, *sql.Tx, Actor, Receipt) error
}

type SQLAtom struct {
	DB *sql.DB
	Ctx context.Context
	Access M2Access
	Bind func(*sql.Tx, Transaction) Transaction
}

type commandRow struct {
	store SQLAtom
	tx *sql.Tx
	key Key
	id string
	actor Actor
	checked, found, recorded bool
}

func NewEventID() (string, error) {
	var b [24]byte
	if _, err := rand.Read(b[:]); err != nil { return "", Unavailable }
	return hex.EncodeToString(b[:]), nil
}

func (s SQLAtom) Within(key Key, id string, apply func(Transaction) error) error {
	if s.DB == nil || s.Ctx == nil || s.Access == nil || s.Bind == nil || apply == nil ||
		!key.Valid() || id == "" || len(id) > 512 || strings.IndexByte(id, 0) >= 0 { return Invalid }
	tx, err := s.DB.BeginTx(s.Ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil { return Unavailable }
	defer tx.Rollback()
	// Collisions only serialize unrelated requests. Full keys and the PK, not
	// the advisory lock hash, decide equality. No transparent replay on 40001.
	lock := strconv.Itoa(len(key.ID))+":"+key.ID+":"+strconv.FormatUint(key.Generation,10)+":"+id
	if _, err = tx.ExecContext(s.Ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, lock); err != nil { return Unavailable }
	row := &commandRow{store:s, tx:tx, key:key, id:id}
	bound := s.Bind(tx, row)
	if bound == nil { return Unavailable }
	if err = apply(bound); err != nil { return err }
	if !row.checked || row.recorded == row.found || row.actor.Key() != key { return Unavailable }
	live, err := s.Access.LockActor(s.Ctx, tx, row.actor.Ticket)
	if err != nil || live.Ticket != row.actor.Ticket || live.Key() != key ||
		live.At.Before(row.actor.At) || live.Authorize() != nil { return Denied }
	if err = tx.Commit(); err != nil { return Unavailable }
	return nil
}

func (r *commandRow) Context(t devices.Ticket) (Actor, error) {
	if r.actor.Key().Valid() || r.checked { return Actor{}, Denied }
	a, err := r.store.Access.LockActor(r.store.Ctx, r.tx, t)
	if err != nil { return Actor{}, err }
	if a.Key() != r.key || a.Ticket != t || a.Authorize() != nil { return Actor{}, Denied }
	// Keep the first HTTP result byte-compatible with PostgreSQL timestamptz.
	a.At = a.At.UTC().Truncate(time.Microsecond)
	r.actor = a
	return a, nil
}

func (r *commandRow) Previous() (Receipt, bool, error) {
	if r.checked || r.actor.Authorize() != nil { return Receipt{}, false, Denied }
	var result Receipt
	result.Command.Actor, result.Command.ID = r.key, r.id
	err := r.tx.QueryRowContext(r.store.Ctx, `SELECT kind,resource,binding,event_id,subject,item_seq,revision,committed_at
		FROM m2.operations WHERE owner_id=$1 AND generation=$2 AND operation_id=$3 FOR UPDATE`,
		r.key.ID,r.key.Generation,r.id).Scan(&result.Command.Kind,&result.Command.Resource,&result.Command.ContentBinding,
		&result.EventID,&result.Subject,&result.Seq,&result.Revision,&result.At)
	if errors.Is(err, sql.ErrNoRows) { r.checked = true; return Receipt{}, false, nil }
	if err != nil { return Receipt{}, false, Unavailable }
	if result.EventID == "" || result.Subject == "" || result.Revision == 0 || result.At.IsZero() ||
		result.At.After(r.actor.At) || result.Command.ContentBinding == "" { return Receipt{}, false, Stale }
	if err = r.store.Access.ReplayAllowed(r.store.Ctx, r.tx, r.actor, result); err != nil { return Receipt{}, false, err }
	result.At = result.At.UTC()
	r.checked, r.found = true, true
	return result, true, nil
}

func (r *commandRow) Record(v Receipt, changes []Change) error {
	cmd := v.Command
	if !r.checked || r.found || r.recorded || cmd.Actor != r.key || cmd.ID != r.id ||
		v.EventID == "" || v.Subject == "" || v.Revision == 0 || !v.At.Equal(r.actor.At) || len(changes)==0 { return Invalid }
	ctx := r.store.Ctx
	res, err := r.tx.ExecContext(ctx, `INSERT INTO m2.operations
		(owner_id,generation,operation_id,kind,resource,binding,event_id,subject,item_seq,revision,committed_at)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`,r.key.ID,r.key.Generation,r.id,cmd.Kind,
		cmd.Resource,cmd.ContentBinding,v.EventID,v.Subject,v.Seq,v.Revision,v.At)
	if err != nil { return Unavailable }
	if n,e := res.RowsAffected(); e != nil || n != 1 { return Unavailable }
	for _, change := range changes {
		who := change.Audience
		if !who.Valid() || change.Kind=="" || change.Subject=="" || change.Revision==0 ||
			(change.Scope!="viewer" && change.Scope!="self") || change.Scope=="self" && who!=r.key { return Invalid }
		switch change.Kind {
		case "quota.changed", "quota.reserved", "object.staged", "object.ready", "reference.revoked":
			if change.Scope!="self" || change.Room!="" { return Invalid }
		case "group.changed", "group.policy", "group.joined":
			if change.Room=="" || change.Subject!=change.Room { return Invalid }
		}
		event,e := NewEventID(); if e!=nil { return e }
		var next uint64
		err = r.tx.QueryRowContext(ctx, `INSERT INTO m2.streams AS s(owner_id,generation,through) VALUES($1,$2,1)
			ON CONFLICT(owner_id,generation) DO UPDATE SET through=s.through+1 RETURNING through`,who.ID,who.Generation).Scan(&next)
		if err!=nil || next==0 { return Unavailable }
		var msgSeq uint64
		if strings.HasPrefix(change.Kind,"message.") || change.Kind=="read.changed" || change.Kind=="attachment.committed" {
			if v.Seq==0 || change.Room=="" { return Invalid }; msgSeq=v.Seq
		}
		res,err = r.tx.ExecContext(ctx, `INSERT INTO m2.changes
			(owner_id,generation,seq,event_id,source_event,kind,room,subject,revision,message_seq)
			VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,who.ID,who.Generation,next,event,v.EventID,
			change.Kind,change.Room,change.Subject,change.Revision,msgSeq)
		if err!=nil { return Unavailable }
		if n,e := res.RowsAffected(); e!=nil || n!=1 { return Unavailable }
	}
	r.recorded = true
	return nil
}
