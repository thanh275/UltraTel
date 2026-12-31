package contacts

import (
	"context"
	"crypto/hmac"
	"database/sql"
	"regexp"
	"time"

	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/control"
	"ultratel.local/chat/internal/identity"
	p "ultratel.local/chat/internal/profile"
)

// DirectRooms is the same room authority used for inbox and messaging.
// LockDirect locks the unordered generation pair, including a missing row.
// A cleared conversation keeps its identity. InsertDirect creates both seats
// and the normal inbox projection in tx, without delivering anything.
type DirectRooms interface {
	LockDirect(context.Context, *sql.Tx, c.Key, c.Key) (c.Room, bool, error)
	InsertDirect(context.Context, *sql.Tx, c.Key, c.Key, string) error
}

// QueueContact writes to the supervisor's existing transactional ChatNext
// source. "join" has no ticket. "stage" resolves only the recipient's
// canonical installations there. Enqueue and delivery never share a call.
type QueueContact func(context.Context, *sql.Tx, string, string, string, c.Key) error

type JoinRows struct {
	repo    *Repository
	db      *sql.DB
	rooms   DirectRooms
	enqueue QueueContact
}

func (r *Repository) Joins(db *sql.DB, rooms DirectRooms, enqueue QueueContact) (*JoinRows, error) {
	if r == nil || r.auth.Current == nil || !r.auth.Current() ||
		db == nil || registrationJoinNil(rooms) || enqueue == nil {
		return nil, c.Unavailable
	}
	return &JoinRows{repo: r, db: db, rooms: rooms, enqueue: enqueue}, nil
}

var joinEvent = regexp.MustCompile(`^cj_[0-9a-f]{48}$`)

// The encrypted receipt carries no phone, raw credential or session. The
// subscription tag is scoped to the exact owner generation. Fresh is chosen
// only once, before publishing a committed registration to the supervisor.
type joinRecord struct {
	Flow, Operation, Fresh, Row string
	LastSync                    uint64
	Tag                         [32]byte
	Source                      PermissionSubject
}
type joinEntry struct {
	id      rowIdentity
	record  joinRecord
	phase   string
	claimed bool
}

func (j joinEntry) pair() Pair { return Pair{Owner: j.id.Owner, Target: j.id.Target} }

func (j joinEntry) valid() bool {
	s := j.record
	return validContactKey(j.id.Owner) && validContactKey(j.id.Target) && j.id.Owner != j.id.Target &&
		joinEvent.MatchString(j.id.Event) && j.id.Consent > 0 && s.LastSync > 0 && s.Source.valid() &&
		s.Source.Owner == j.id.Owner && s.Tag != [32]byte{} && contactID.MatchString(s.Flow) &&
		contactID.MatchString(s.Operation) && contactID.MatchString(s.Fresh) &&
		(((j.phase == "pending" || j.phase == "suppressed") && s.Row == "") || ((j.phase == "staged" || j.phase == "processed") && contactID.MatchString(s.Row)))
}

func (j *JoinRows) read(ctx context.Context, tx *sql.Tx, event string, pair Pair) (joinEntry, error) {
	var zero, e joinEntry
	if j == nil || !j.repo.live(ctx, tx) {
		return zero, c.Unavailable
	}
	const base = `SELECT owner_id,generation,target_id,target_generation,consent_version,event_id,phase,
 COALESCE(claimant=pg_current_xact_id_if_assigned(),false),sealed FROM m2.contact_joins WHERE environment=$1`
	var row *sql.Row
	e.id.Environment = j.repo.auth.Environment
	if event != "" {
		if !joinEvent.MatchString(event) {
			return zero, c.Invalid
		}
		row = tx.QueryRowContext(ctx, base+` AND event_id=$2 FOR UPDATE`, e.id.Environment, event)
	} else {
		if !validContactKey(pair.Owner) || !validContactKey(pair.Target) || pair.Owner == pair.Target {
			return zero, c.Invalid
		}
		row = tx.QueryRowContext(ctx, base+` AND owner_id=$2 AND generation=$3 AND target_id=$4 AND target_generation=$5 FOR UPDATE`,
			e.id.Environment, pair.Owner.ID, pair.Owner.Generation, pair.Target.ID, pair.Target.Generation)
	}
	var encrypted []byte
	id := &e.id
	err := row.Scan(&id.Owner.ID, &id.Owner.Generation, &id.Target.ID, &id.Target.Generation, &id.Consent, &id.Event, &e.phase, &e.claimed, &encrypted)
	if err == sql.ErrNoRows {
		return zero, c.Denied
	}
	if err != nil {
		return zero, c.Unavailable
	}
	id.Purpose = "join.v1." + e.phase
	if err = j.repo.open(ctx, tx, *id, encrypted, &e.record); err != nil {
		return zero, err
	}
	if !e.valid() || event != "" && event != id.Event || event == "" && e.pair() != pair {
		return zero, c.Stale
	}
	return e, nil
}

func (j *JoinRows) subscription(ctx context.Context, tx *sql.Tx, owner c.Key, number string) (uint64, [32]byte, error) {
	var version uint64
	var zero [32]byte
	tag, err := j.repo.tag(ctx, tx, owner, number)
	if err != nil {
		return 0, zero, err
	}
	const find = `SELECT consent_version FROM m2.contact_subscriptions
 WHERE owner_id=$1 AND generation=$2 AND number_tag=$3 FOR UPDATE`
	err = tx.QueryRowContext(ctx, find, owner.ID, owner.Generation, tag).Scan(&version)
	if err == sql.ErrNoRows {
		return 0, zero, nil
	}
	if err != nil || version == 0 {
		return 0, zero, c.Unavailable
	}
	return version, [32]byte(tag), nil
}

// Match a new registration without creating a cross-owner phone index. An
// inactive permission or privacy denial is a non-match, not an enrollment
// failure. Corrupt rows and unavailable providers abort the transaction.
func (j *JoinRows) match(ctx context.Context, tx *sql.Tx, owner c.Key, target p.Person, flow, op string, span *joinWindow) error {
	r := j.repo
	version, tag, err := j.subscription(ctx, tx, owner, target.Phone)
	if err != nil || version == 0 {
		return err
	}
	person, err := r.person(ctx, tx, owner, false)
	if err == c.Denied {
		return nil
	}
	if err != nil {
		return err
	}
	d := p.Directory{People: map[c.Key]p.Person{owner: person, target.Key: target}}
	if !visible(d, owner, target.Key, Selector{By: "phone", Value: target.Phone}) {
		return nil
	}
	state, err := r.loadBook(ctx, tx, owner)
	if err != nil {
		return err
	}
	v := state.Book.Consent
	if !syncEligible(v) || version != v.Version || state.LastSync == 0 {
		return c.Stale
	}
	if _, err = r.permission(ctx, tx, state.Source); err == c.Denied {
		return nil
	} else if err != nil {
		return err
	}
	event, err := c.NewEventID()
	if err != nil {
		return c.Unavailable
	}
	fresh, err := c.NewEventID()
	if err != nil {
		return c.Unavailable
	}
	id := rowIdentity{Purpose: "join.v1.pending", Environment: r.auth.Environment, Owner: owner, Target: target.Key, Consent: v.Version, Event: "cj_" + event}
	record := joinRecord{Flow: flow, Operation: op, Fresh: fresh, LastSync: state.LastSync, Tag: tag, Source: state.Source}
	encrypted, err := r.seal(ctx, tx, id, record)
	if err != nil {
		return err
	}
	const insert = `INSERT INTO m2.contact_joins
 (environment,event_id,owner_id,generation,target_id,target_generation,consent_version,phase,sealed)
 VALUES($1,$2,$3,$4,$5,$6,$7,'pending',$8)`
	if err = oneContact(tx.ExecContext(ctx, insert, id.Environment, id.Event,
		owner.ID, owner.Generation, target.Key.ID, target.Key.Generation, version, encrypted)); err != nil {
		return err
	}
	if j.enqueue(ctx, tx, id.Environment, "join", id.Event, c.Key{}) != nil || !r.live(ctx, tx) {
		return c.Unavailable
	}
	// A lock or outbox callback may outlive signed permission.
	if err = j.authorized(ctx, tx, joinEntry{record: record}); err != nil {
		return err
	}
	return span.include(ctx, tx, id.Environment, state.Source)
}

// These rows have just been checked and locked by permission. Keep
// the intersection of all signed time windows across the keyset scan.
// This needs constant space regardless of how many subscribers match.
type joinWindow struct{ earliest, expires int64 }

func (w *joinWindow) include(ctx context.Context, tx *sql.Tx, env string, s PermissionSubject) error {
	const timing = `SELECT p.issued_us,p.expires_us,d.valid_until,d.blocked_until FROM m2.contact_permissions p
 JOIN authority.device d ON (d.environment,d.account_id,d.generation,d.device_id,d.session_digest,d.pin_epoch,d.device_epoch,d.issued_epoch)=
 (p.environment,p.owner_id,p.generation,p.device_id,p.session_digest,p.pin_epoch,p.device_epoch,p.issued_epoch)
 WHERE p.environment=$1 AND p.owner_id=$2 AND p.generation=$3 AND p.device_id=$4 AND p.session_digest=$5 AND p.pin_epoch=$6
 AND p.device_epoch=$7 AND p.issued_epoch=$8 AND p.allowed AND p.grant_serial=$9 FOR SHARE OF p,d`
	var start, end int64
	var bound time.Time
	var blocked sql.NullTime
	if tx.QueryRowContext(ctx, timing, env, s.Owner.ID, s.Owner.Generation, s.Device, s.Session[:], s.PinEpoch, s.DeviceEpoch, s.IssuedEpoch, s.Grant).Scan(&start, &end, &bound, &blocked) != nil || bound.IsZero() {
		return c.Unavailable
	}
	end = min(end, bound.UnixMicro())
	// A device cooldown is a lower bound too, even on clock rollback.
	if blocked.Valid {
		start = max(start, blocked.Time.UnixMicro())
	}
	if end <= start || start <= 0 {
		return c.Denied
	}
	w.earliest = max(w.earliest, start)
	if w.expires == 0 || w.expires > end {
		w.expires = end
	}
	return nil
}

// StageRegistration runs only from the verified enrollment writer. The
// deferred principal FK is satisfied by projectFirst before the same commit.
func (j *JoinRows) StageRegistration(ctx context.Context, tx *sql.Tx, env, flow, op string, plan control.RegistrationPlan) error {
	if j == nil || !j.repo.live(ctx, tx) || env != j.repo.auth.Environment {
		return c.Unavailable
	}
	r := j.repo
	if err := r.lock(ctx, tx); err != nil {
		return err
	}
	intent := plan.Intent
	o := intent.New
	k := c.Key{ID: o.ID, Generation: o.Generation}
	replacing := plan.Expected.ID != ""
	if !contactID.MatchString(flow) || !contactID.MatchString(op) || plan.Pending || plan.Flow.Step() != identity.Done || intent.FlowID != flow ||
		!validContactKey(k) || o.Generation != 1 || o.Revision != 1 || o.PinEpoch != 1 || o.PhoneRef == "" || plan.Registry.Owner != o ||
		intent.Profile.NewID != k.ID || intent.RevokeOld != replacing || intent.Supersedes != plan.Expected.ID {
		return c.Denied
	}
	target, err := r.person(ctx, tx, k, true)
	if err != nil {
		return err
	}
	if target.Username != intent.Profile.Username || target.Name != intent.Profile.DisplayName || len(target.Contacts) != 0 {
		return c.Stale
	}
	key, err := r.find(ctx, tx, Selector{By: "phone", Value: target.Phone})
	if err != nil || key != k {
		return c.Stale
	}
	fresh := emptyBook(k, replacing)
	if err = r.saveBook(ctx, tx, bookState{Book: fresh}, bookState{Book: fresh, Revision: 1}); err != nil {
		return err
	}
	// Keyset pages cap memory and close the result cursor before any nested SQL.
	const page = `SELECT DISTINCT s.owner_id,s.generation FROM m2.contact_subscriptions s
 JOIN d1.accounts a ON (a.id,a.generation)=(s.owner_id,s.generation)
 JOIN authority.principal p ON (p.account_id,p.generation)=(s.owner_id,s.generation)
 WHERE p.environment=$1 AND a.status='active' AND s.owner_id<>$2
 AND (s.owner_id,s.generation)>($3,$4) ORDER BY s.owner_id,s.generation LIMIT 128`
	var span joinWindow
	var cursor c.Key
	for {
		rows, err := tx.QueryContext(ctx, page, env, k.ID, cursor.ID, cursor.Generation)
		if err != nil {
			return c.Unavailable
		}
		batch := make([]c.Key, 0, 128)
		for rows.Next() {
			var owner c.Key
			if rows.Scan(&owner.ID, &owner.Generation) != nil || !validContactKey(owner) {
				rows.Close()
				return c.Unavailable
			}
			batch = append(batch, owner)
		}
		if rows.Close() != nil || rows.Err() != nil || !r.live(ctx, tx) {
			return c.Unavailable
		}
		for _, owner := range batch {
			if err = j.match(ctx, tx, owner, target, flow, op, &span); err != nil {
				return err
			}
			cursor = owner
		}
		if len(batch) < 128 {
			break
		}
	}
	if span.expires != 0 {
		var at time.Time
		if tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&at) != nil {
			return c.Unavailable
		}
		if at.UnixMicro() < span.earliest || at.UnixMicro() >= span.expires {
			return c.Denied
		}
	}
	if !r.live(ctx, tx) {
		return c.Unavailable
	}
	return nil
}

// registrationDirectory exposes only the exact tag authenticated by this
// event and locked transaction. A DirectoryHost passed to RegistrationJoin
// must not become an unrestricted lookup service.
type registrationDirectory struct {
	*DirectoryRows
	joins *JoinRows
	entry *joinEntry
}

func (v registrationDirectory) IndexNumber(ctx context.Context, tx *sql.Tx, owner c.Key, number string) ([]byte, error) {
	if v.DirectoryRows == nil || v.joins == nil || !v.repo.live(ctx, tx) || !validContactKey(owner) {
		return nil, c.Unavailable
	}
	var e joinEntry
	if v.entry != nil {
		if v.tx != tx {
			return nil, c.Denied
		}
		e = *v.entry
	} else {
		target, err := v.repo.find(ctx, tx, Selector{By: "phone", Value: number})
		if err != nil {
			return nil, err
		}
		e, err = v.joins.read(ctx, tx, "", Pair{Owner: owner, Target: target})
		if err != nil {
			return nil, err
		}
		if e.phase != "pending" || !e.claimed {
			return nil, c.Denied
		}
	}
	if e.id.Owner != owner {
		return nil, c.Denied
	}
	tag, err := v.repo.tag(ctx, tx, owner, number)
	if err != nil {
		return nil, err
	}
	if !hmac.Equal(tag, e.record.Tag[:]) {
		return nil, c.Denied
	}
	return tag, nil
}

func (j *JoinRows) recheck(ctx context.Context, tx *sql.Tx, e joinEntry, s bookState, d p.Directory) (Match, Subscription, error) {
	var none Match
	var empty Subscription
	pair := e.pair()
	v := s.Book.Consent
	if !syncEligible(v) || v.Version != e.id.Consent || v.Owner != pair.Owner || s.LastSync != e.record.LastSync || s.Source != e.record.Source {
		return none, empty, c.Denied
	}
	if _, err := j.repo.permission(ctx, tx, s.Source); err != nil {
		return none, empty, err
	}
	phone := d.People[pair.Target].Phone
	if !visible(d, pair.Owner, pair.Target, Selector{By: "phone", Value: phone}) {
		return none, empty, c.Denied
	}
	current, err := j.repo.find(ctx, tx, Selector{By: "phone", Value: phone})
	if err != nil {
		return none, empty, err
	}
	if current != pair.Target {
		return none, empty, c.Denied
	}
	// A number change is a terminal denial. Distinguish it from a
	// failed subscription-index provider before ConfirmMatch sanitizes errors.
	tag, err := j.repo.tag(ctx, tx, pair.Owner, phone)
	if err != nil {
		return none, empty, err
	}
	if !hmac.Equal(tag, e.record.Tag[:]) {
		return none, empty, c.Denied
	}
	m := Match{Pair: pair, NormalizedNumber: phone, ConsentVersion: v.Version}
	rows := SubscriptionRows{DirectoryHost: registrationDirectory{DirectoryRows: &DirectoryRows{repo: j.repo, tx: tx}, joins: j, entry: &e}}
	sub, err := rows.ConfirmMatch(ctx, tx, m)
	if err != nil {
		return none, empty, err
	}
	return m, sub, nil
}
