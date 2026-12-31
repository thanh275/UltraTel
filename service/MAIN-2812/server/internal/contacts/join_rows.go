package contacts

import (
	"context"
	"database/sql"
	"reflect"

	"ultratel.local/chat/internal/alerts"
	c "ultratel.local/chat/internal/chatcore"
	p "ultratel.local/chat/internal/profile"
)

var _ JoinHost = (*JoinRows)(nil)

type lockedJoin struct {
	entry     joinEntry
	state     bookState
	directory p.Directory
	match     Match
	sub       Subscription
}

func (v lockedJoin) plan() (JoinChange, error) {
	return PlanJoined(v.state.Book, v.directory, v.sub, v.match, v.entry.record.Fresh, v.entry.id.Event)
}

func (j *JoinRows) direct(ctx context.Context, tx *sql.Tx, pair Pair) (string, error) {
	room, exists, err := j.rooms.LockDirect(ctx, tx, pair.Owner, pair.Target)
	if err != nil || !j.repo.live(ctx, tx) {
		return "", c.Unavailable
	}
	if !exists {
		if room.ID != "" || room.Version != 0 || room.Kind != "" || len(room.Members) != 0 {
			return "", c.Stale
		}
		return "", nil
	}
	_, left := room.Seat(pair.Owner)
	_, right := room.Seat(pair.Target)
	if room.Kind != c.Direct || !left || !right || !contactID.MatchString(room.ID) {
		return "", c.Stale
	}
	return room.ID, nil
}

// All mutable state is reloaded under the caller's serializable transaction.
// The handle carries no in-memory claim shared across deliveries.
func (j *JoinRows) locked(ctx context.Context, tx *sql.Tx, e joinEntry) (lockedJoin, error) {
	var zero lockedJoin
	pair := e.pair()
	only := pair.Target
	if e.phase == "pending" && e.claimed {
		only = c.Key{}
	}
	state, d, err := j.repo.directory(ctx, tx, pair.Owner, only)
	if err != nil {
		return zero, err
	}
	if !d.Live(pair.Target) {
		target, err := j.repo.person(ctx, tx, pair.Target, false)
		if err != nil {
			return zero, err
		}
		d.People[pair.Target] = target
	}
	m, sub, err := j.recheck(ctx, tx, e, state, d)
	if err != nil {
		return zero, err
	}
	room, err := j.direct(ctx, tx, pair)
	if err != nil {
		return zero, err
	}
	b := &state.Book
	switch e.phase {
	case "pending":
		if b.Seen[pair] || b.Rows[pair] != "" {
			return zero, c.Stale
		}
		// A prior direct conversation predates this notification. Reuse its
		// authoritative row without changing either participant's history floor.
		if room != "" {
			if b.Rows == nil {
				b.Rows = make(map[Pair]string)
			}
			b.Rows[pair] = room
		}
	case "staged", "processed":
		if !b.Seen[pair] || room == "" || room != e.record.Row || b.Rows[pair] != room || !d.People[pair.Owner].Contacts[pair.Target] {
			return zero, c.Stale
		}
	default:
		return zero, c.Stale
	}
	// Time can advance inside the direct room lock or subscription callbacks.
	if err = j.authorized(ctx, tx, e); err != nil {
		return zero, err
	}
	return lockedJoin{entry: e, state: state, directory: d, match: m, sub: sub}, nil
}

func (j *JoinRows) authorized(ctx context.Context, tx *sql.Tx, e joinEntry) error {
	got, err := j.repo.permission(ctx, tx, e.record.Source)
	if err != nil {
		return err
	}
	if got != e.record.Source {
		return c.Denied
	}
	return nil
}

func (j *JoinRows) Claim(ctx context.Context, tx *sql.Tx, id string) (Match, bool, error) {
	var zero Match
	if j == nil || !joinEvent.MatchString(id) {
		return zero, false, c.Invalid
	}
	if err := j.repo.lock(ctx, tx); err != nil {
		return zero, false, err
	}
	e, err := j.read(ctx, tx, id, Pair{})
	if err != nil {
		return zero, false, err
	}
	if e.phase == "processed" && !e.claimed {
		return zero, false, nil
	}
	if e.phase != "pending" || e.claimed {
		return zero, false, c.Stale
	}
	const claim = `UPDATE m2.contact_joins SET claimant=pg_current_xact_id()
 WHERE environment=$1 AND event_id=$2 AND phase='pending' AND claimant IS NULL`
	if err = oneContact(tx.ExecContext(ctx, claim, e.id.Environment, id)); err != nil {
		return zero, false, err
	}
	e.claimed = true
	v, err := j.locked(ctx, tx, e)
	if err != nil {
		return zero, false, err
	}
	return v.match, true, nil
}

func (j *JoinRows) pending(ctx context.Context, tx *sql.Tx, pair Pair) (lockedJoin, error) {
	var zero lockedJoin
	if j == nil {
		return zero, c.Unavailable
	}
	if err := j.repo.lock(ctx, tx); err != nil {
		return zero, err
	}
	e, err := j.read(ctx, tx, "", pair)
	if err != nil {
		return zero, err
	}
	if e.phase != "pending" || !e.claimed {
		return zero, c.Stale
	}
	return j.locked(ctx, tx, e)
}

func (j *JoinRows) LockJoin(ctx context.Context, tx *sql.Tx, pair Pair) (Book, p.Directory, Match, string, string, error) {
	v, err := j.pending(ctx, tx, pair)
	if err != nil {
		return Book{}, p.Directory{}, Match{}, "", "", err
	}
	return copyBook(v.state.Book), v.directory, v.match, v.entry.record.Fresh, v.entry.id.Event, nil
}

func (j *JoinRows) transition(ctx context.Context, tx *sql.Tx, e joinEntry, to, row string) error {
	if !e.claimed || !(e.phase == "pending" && to == "staged" || e.phase == "staged" && to == "processed" && e.record.Row == row) {
		return c.Stale
	}
	id := e.id
	id.Purpose = "join.v1." + to
	e.record.Row = row
	encrypted, err := j.repo.seal(ctx, tx, id, e.record)
	if err != nil {
		return err
	}
	const cas = `UPDATE m2.contact_joins SET phase=$3,sealed=$4,
 claimant=CASE WHEN $3='processed' THEN NULL ELSE claimant END
 WHERE environment=$1 AND event_id=$2 AND phase=$5 AND claimant=pg_current_xact_id()
 AND owner_id=$6 AND generation=$7 AND target_id=$8 AND target_generation=$9 AND consent_version=$10`
	return oneContact(tx.ExecContext(ctx, cas, id.Environment, id.Event, to, encrypted, e.phase,
		id.Owner.ID, id.Owner.Generation, id.Target.ID, id.Target.Generation, id.Consent))
}

func (j *JoinRows) PersistJoin(ctx context.Context, tx *sql.Tx, m Match, change JoinChange) error {
	v, err := j.pending(ctx, tx, m.Pair)
	if err != nil {
		return err
	}
	if v.match != m {
		return c.Stale
	}
	expected, err := v.plan()
	if err != nil {
		return err
	}
	if !expected.Joining.Notify || expected.Event == nil || !reflect.DeepEqual(expected, change) {
		return c.Stale
	}
	pair, row := m.Pair, expected.Joining.Row
	if expected.Joining.CreateRow {
		if err = j.rooms.InsertDirect(ctx, tx, pair.Owner, pair.Target, row); err != nil {
			return c.Unavailable
		}
	}
	actual, err := j.direct(ctx, tx, pair)
	if err != nil {
		return err
	}
	if actual != row {
		return c.Stale
	}
	next := v.state
	next.Revision++
	next.Book = expected.Book
	if err = j.repo.saveBook(ctx, tx, v.state, next); err != nil {
		return err
	}
	if err = j.repo.publish(ctx, tx, next.Book, expected.Directory); err != nil {
		return err
	}
	// The staged row is the durable joined event. Finish seals the processed
	// receipt and queues only its opaque ID in this same transaction.
	if err = j.transition(ctx, tx, v.entry, "staged", row); err != nil {
		return err
	}
	return j.authorized(ctx, tx, v.entry)
}

func (j *JoinRows) Finish(ctx context.Context, tx *sql.Tx, id string, m Match) error {
	if j == nil || !joinEvent.MatchString(id) {
		return c.Invalid
	}
	if err := j.repo.lock(ctx, tx); err != nil {
		return err
	}
	e, err := j.read(ctx, tx, id, Pair{})
	if err != nil {
		return err
	}
	if e.phase != "staged" || !e.claimed || e.pair() != m.Pair {
		return c.Stale
	}
	v, err := j.locked(ctx, tx, e)
	if err != nil {
		return err
	}
	if v.match != m {
		return c.Denied
	}
	if err = j.transition(ctx, tx, e, "processed", e.record.Row); err != nil {
		return err
	}
	if j.enqueue(ctx, tx, e.id.Environment, "stage", id, m.Pair.Owner) != nil {
		return c.Unavailable
	}
	return j.authorized(ctx, tx, e)
}

func (j *JoinRows) Delivery() RegistrationJoin {
	if j == nil || j.repo == nil {
		return RegistrationJoin{}
	}
	// RegistrationJoin uses this transaction-neutral host only for IndexNumber.
	// All interactive methods require a unit opened against their own tx.
	return RegistrationJoin{DB: j.db, Directory: registrationDirectory{DirectoryRows: &DirectoryRows{repo: j.repo}, joins: j}, Host: j, Claim: j.Claim, Finish: j.Finish}
}

// Eligible runs under the existing outbox claim before it reaches the
// single ChatNext consumer. A revoked pending match becomes a separate
// terminal suppression, never a successful registration notification.
// Claim repeats all gates in its own transaction to close the race.
func (j *JoinRows) Eligible(ctx context.Context, id string, current func() bool) (bool, error) {
	if j == nil || j.db == nil || ctx == nil || ctx.Err() != nil || current == nil || !current() || !joinEvent.MatchString(id) {
		return false, c.Unavailable
	}
	tx, err := j.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return false, c.Unavailable
	}
	defer tx.Rollback()
	if err = j.repo.lock(ctx, tx); err != nil {
		return false, err
	}
	e, err := j.read(ctx, tx, id, Pair{})
	if err != nil {
		return false, err
	}
	if e.claimed || !current() {
		return false, c.Stale
	}
	switch e.phase {
	case "suppressed":
		return false, nil
	case "processed":
		return true, nil
	case "pending":
	default:
		return false, c.Stale
	}
	if _, err = j.locked(ctx, tx, e); err == nil {
		if !current() || !j.repo.live(ctx, tx) {
			return false, c.Unavailable
		}
		return true, nil
	} else if err != c.Denied {
		return false, err
	}
	e.id.Purpose = "join.v1.suppressed"
	encrypted, err := j.repo.seal(ctx, tx, e.id, e.record)
	if err != nil {
		return false, err
	}
	const suppress = `UPDATE m2.contact_joins SET phase='suppressed',sealed=$3
 WHERE environment=$1 AND event_id=$2 AND phase='pending' AND claimant IS NULL`
	if err = oneContact(tx.ExecContext(ctx, suppress, e.id.Environment, id, encrypted)); err != nil {
		return false, err
	}
	if !j.repo.live(ctx, tx) || !current() || tx.Commit() != nil {
		return false, c.Unavailable
	}
	return false, nil
}

// JoinedAlert is called at both staging and wake handoff. ID, recipient,
// visibility, direct membership, subscription, original sync and permission
// are checked from current locked rows. The caller must also load the exact
// notice actor, alert target and canonical per-owner notification preferences.
func (j *JoinRows) JoinedAlert(ctx context.Context, tx *sql.Tx, recipient c.Key, id string) (p.Directory, alerts.Event, error) {
	var empty p.Directory
	var none alerts.Event
	if j == nil || !validContactKey(recipient) || !joinEvent.MatchString(id) {
		return empty, none, c.Denied
	}
	if err := j.repo.lock(ctx, tx); err != nil {
		return empty, none, err
	}
	e, err := j.read(ctx, tx, id, Pair{})
	if err != nil {
		return empty, none, err
	}
	if e.phase != "processed" || e.claimed || e.id.Owner != recipient {
		return empty, none, c.Denied
	}
	v, err := j.locked(ctx, tx, e)
	if err != nil {
		return empty, none, err
	}
	return v.directory, alerts.Event{ID: id, Kind: "joined", To: recipient, From: e.id.Target}, nil
}
