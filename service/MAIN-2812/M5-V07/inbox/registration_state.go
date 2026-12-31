package inbox

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"ultratel.local/chat/internal/access"
	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/control"
	"ultratel.local/chat/internal/devices"
	"ultratel.local/chat/internal/identity"
)

var registrationNumber = regexp.MustCompile(`^\+?[0-9]{6,15}$`)

func registrationPhoneIndex(index string) bool {
	return registrationIndex.MatchString(index) && index != strings.Repeat("0", 64)
}

func registrationOne(result sql.Result, err error) error {
	if err != nil || missingReceiver(result) {
		return c.Unavailable
	}
	n, err := result.RowsAffected()
	if err != nil || n != 1 {
		return c.Stale
	}
	return nil
}

func (t *registrationTurn) lockSubject(ctx context.Context, tx *sql.Tx) (devices.Registry, error) {
	b := t.issue.Binding
	w, o := b.Witness, b.Owner
	var empty devices.Registry
	if !registrationPhoneIndex(b.PhoneIndex) {
		return empty, c.Denied
	}
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "a1.phone."+b.PhoneIndex); err != nil {
		return empty, c.Unavailable
	}
	var fresh bool
	const q = `SELECT NOT EXISTS(SELECT FROM d1.accounts WHERE id=$2 OR
 (phone_index=$3 AND id<>$4 AND status<>'terminated'))
 AND NOT EXISTS(SELECT FROM authority.principal WHERE environment=$1 AND account_id=$2)
 AND NOT EXISTS(SELECT FROM authority.retired WHERE environment=$1 AND account_id=$2)
 AND NOT EXISTS(SELECT FROM authority.device WHERE environment=$1 AND session_digest=$5)
 AND NOT EXISTS(SELECT FROM authority.registration_receipt WHERE environment=$1 AND session_digest=$5)`
	if tx.QueryRowContext(ctx, q, w.Environment, b.RegisterID, b.PhoneIndex, o.ID, b.SessionDigest[:]).Scan(&fresh) != nil {
		return empty, c.Unavailable
	}
	if !fresh {
		return empty, c.Stale
	}
	if o == (identity.Owner{}) {
		return empty, nil
	}
	var epoch uint64
	const active = `SELECT epoch FROM d1.accounts WHERE id=$1 AND generation=$2 AND status='active'
 AND phone_index=$3 FOR UPDATE`
	if tx.QueryRowContext(ctx, active, o.ID, o.Generation, b.PhoneIndex).Scan(&epoch) != nil || epoch != b.OwnerEpoch {
		return empty, c.Stale
	}
	scope := access.Scope{Account: o.ID, Generation: o.Generation, Device: w.Device, PinEpoch: o.PinEpoch}
	r, n, err := t.issue.Registry.Load(ctx, tx, scope)
	if err != nil || n == 0 || r.Owner != o || !t.live(ctx) {
		return empty, c.Denied
	}
	return r, nil
}
func (t *registrationTurn) claim(ctx context.Context, tx *sql.Tx, g registrationGrant) (control.Snapshot, control.Enroll, bool, error) {
	var zero control.Snapshot
	var none control.Enroll
	b := t.issue.Binding
	if g != t.grant || tx == nil || !t.live(ctx) {
		return zero, none, false, c.Denied
	}
	// d1.control is already exclusive. Pin the original owner, flow and
	// operation in order. Immutable receipts need no UPDATE privilege.
	reg, subjectErr := t.lockSubject(ctx, tx)
	// A committed replacement no longer has a live old subject. Permit only
	// the exact immutable receipt in that case, never another admission.
	if subjectErr != nil && subjectErr != c.Stale {
		return zero, none, false, subjectErr
	}
	f, n, err := t.issue.Flows.Load(ctx, tx, g.key.Flow)
	if err != nil {
		return zero, none, false, c.Stale
	}
	if _, err = tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "a1.registration."+g.key.Operation); err != nil {
		return zero, none, false, c.Unavailable
	}
	_, err = t.record(ctx, tx, false)
	if err == nil {
		return zero, none, true, nil
	}
	if subjectErr != nil || err != sql.ErrNoRows || n != b.FlowVersion || !t.sample(ctx, tx) {
		return zero, none, false, c.Stale
	}
	mail, err := f.RegistrationDestination(b.Request, b.Owner, time.Now().UTC())
	if err != nil {
		return zero, none, false, c.Denied
	}
	who, err := t.issue.Resolve(ctx, tx, mail)
	if err != nil || !t.live(ctx) || !token.MatchString(who.PairRef) || !registrationNumber.MatchString(who.Phone) ||
		!utf8.ValidString(who.DisplayName) || strings.TrimSpace(who.DisplayName) == "" || !utf8.ValidString(who.Username) ||
		who.SessionUntil != who.SessionUntil.UTC().Truncate(time.Microsecond) || who.SessionUntil.Year() > 9999 ||
		!who.SessionUntil.After(time.Now().UTC()) || !who.SessionUntil.After(t.lastDB) ||
		!utf8.ValidString(t.issue.Session) || sha256.Sum256([]byte(t.issue.Session)) != b.SessionDigest ||
		t.issue.Info.Platform != b.Request.Platform {
		return zero, none, false, c.Denied
	}
	info, err := json.Marshal(t.issue.Info)
	defer clear(info)
	if err != nil || sha256.Sum256(info) != b.InfoDigest {
		return zero, none, false, c.Denied
	}
	index, err := t.ledger.rooms.Directory.PhoneIndex(ctx, who.Phone)
	if err != nil || index != b.PhoneIndex || !t.live(ctx) {
		return zero, none, false, c.Denied
	}
	if b.Owner.ID != "" {
		old, live, err := t.ledger.rooms.Directory.Current(ctx, tx, c.Key{ID: b.Owner.ID, Generation: b.Owner.Generation})
		if err != nil || !live || old.Phone != who.Phone {
			return zero, none, false, c.Denied
		}
	}
	var taken bool
	// lockSubject holds the exact verified old generation. Its own name
	// can be retained: publish retires it before inserting the successor.
	// No exclusion applies to fresh signups or any other live account.
	const named = `SELECT EXISTS(SELECT FROM d1.accounts
 WHERE status<>'terminated' AND lower(username COLLATE "C")=$1
 AND NOT ($2 AND id=$3 AND generation=$4 AND epoch=$5 AND status='active' AND phone_index=$6))`
	if tx.QueryRowContext(ctx, named, strings.ToLower(who.Username), b.Request.Purpose == identity.Replace && b.Owner.ID != "", b.Owner.ID, b.Owner.Generation, b.OwnerEpoch, b.PhoneIndex).Scan(&taken) != nil || taken || !t.sample(ctx, tx) {
		return zero, none, false, c.Stale
	}
	t.before = control.Snapshot{Flow: f, Registry: reg}
	t.mail, t.who = mail, who
	in := control.Enroll{Operation: g.key.Operation, Device: b.Request.Device, Session: t.issue.Session, Info: t.issue.Info,
		Profile: identity.Registration{NewID: b.RegisterID, DisplayName: who.DisplayName, Username: who.Username}}
	return t.before, in, false, nil
}

func (t *registrationTurn) pair(ctx context.Context, tx *sql.Tx, g registrationGrant, q identity.Request, p identity.Registration, mail string) error {
	b := t.issue.Binding
	if g != t.grant || q != b.Request || mail != t.mail || p != t.bound.profile || t.fence(ctx, tx, g) != nil {
		return c.Denied
	}
	if t.before.Flow.Step() == identity.Pending {
		if _, err := t.record(ctx, tx, true); err != nil {
			return c.Stale
		}
	}
	if t.issue.Confirm(ctx, tx, q, p, mail, t.who.PairRef) != nil || t.fence(ctx, tx, g) != nil {
		return c.Denied
	}
	return nil
}

func (t *registrationTurn) stage(ctx context.Context, tx *sql.Tx, g registrationGrant, p control.RegistrationPlan) (string, time.Time, error) {
	var zero time.Time
	b := t.issue.Binding
	if g != t.grant || !t.sample(ctx, tx) || p.Expected != b.Owner ||
		!t.before.Flow.IsRegistrationStep(p.Flow, t.bound.profile, p.Pending, time.Now().UTC()) {
		return "", zero, c.Denied
	}
	old, n, err := t.issue.Flows.Load(ctx, tx, g.key.Flow)
	if err != nil || n != b.FlowVersion || old != t.before.Flow {
		return "", zero, c.Stale
	}
	// A new lookup while awaiting approval leaves the immutable candidate
	// and the existing D1 application untouched.
	if old != p.Flow {
		if t.issue.Flows.Save(ctx, tx, g.key.Flow, n, p.Flow) != nil {
			return "", zero, c.Stale
		}
		n++
		got, version, err := t.issue.Flows.Load(ctx, tx, g.key.Flow)
		if err != nil || version != n || got != p.Flow {
			return "", zero, c.Stale
		}
	} else if !p.Pending {
		return "", zero, c.Stale
	}
	var room string
	var until time.Time
	if !p.Pending {
		room, err = t.publish(ctx, tx, p)
		if err != nil {
			return "", zero, err
		}
		until = t.who.SessionUntil
	}
	if t.writeRecord(ctx, tx, p.Flow.Step(), n, room, until) != nil || !t.live(ctx) {
		return "", zero, c.Unavailable
	}
	return room, until, nil
}
