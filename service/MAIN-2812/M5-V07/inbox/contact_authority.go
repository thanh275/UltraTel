package inbox

import (
	"context"
	"database/sql"
	"strings"
	"time"

	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/contacts"
	"ultratel.local/chat/internal/control"
	"ultratel.local/chat/internal/devices"
	r "ultratel.local/chat/m5runtime"
)

// ContactStream is the supervisor's single existing chat outbox. EnqueueContact
// inserts in tx without dispatch. Next supplies ALL existing chat event kinds.
// The supervisor holds its normal per-event and per-ticket revocation fences
// through Finish. It must only expand a stage audience to its own devices.
type ContactStream interface {
	EnqueueContact(context.Context, *sql.Tx, string, string, string, c.Key) error
	Next(context.Context, string) (r.ChatClaim, error)
}

type ContactAuthority struct {
	env     string
	db      *sql.DB
	current func() bool
	stream  ContactStream
	joins   *contacts.JoinRows
}

func BindContactAuthority(env string, db *sql.DB, repo *contacts.Repository,
	rooms contacts.DirectRooms, stream ContactStream, current func() bool) (*ContactAuthority, error) {
	if !token.MatchString(env) || db == nil || repo == nil || missingReceiver(rooms) || missingReceiver(stream) || current == nil || !current() {
		return nil, c.Unavailable
	}
	a := &ContactAuthority{env: env, db: db, current: current, stream: stream}
	joins, err := repo.Joins(db, rooms, a.enqueue)
	if err != nil || !current() {
		return nil, c.Unavailable
	}
	a.joins = joins
	return a, nil
}

func (a *ContactAuthority) live(ctx context.Context, env string) bool {
	return a != nil && !missingReceiver(ctx) && ctx.Err() == nil && a.db != nil && a.current != nil && a.current() && a.env == env && a.joins != nil && ctx.Err() == nil
}

func (a *ContactAuthority) enqueue(ctx context.Context, tx *sql.Tx, env, kind, id string, recipient c.Key) error {
	if !a.live(ctx, env) || tx == nil || !strings.HasPrefix(id, "cj_") || !token.MatchString(id) {
		return c.Unavailable
	}
	if !(kind == "join" && recipient == (c.Key{}) || kind == "stage" && recipient.Valid() && token.MatchString(recipient.ID)) {
		return c.Denied
	}
	if a.stream.EnqueueContact(ctx, tx, env, kind, id, recipient) != nil || !a.live(ctx, env) {
		return c.Unavailable
	}
	return nil
}

type contactRegistration struct {
	RegistrationStore
	authority *ContactAuthority
}

var _ RegistrationStore = contactRegistration{}

// Wrap the same A1 store and preserve its original pair, claim and receipt
// checks. Only a newly staged active registration may create a book or join.
func (a *ContactAuthority) Registration(store RegistrationStore) (RegistrationStore, error) {
	if a == nil || a.joins == nil || !a.current() || missingReceiver(store) {
		return nil, c.Unavailable
	}
	if _, already := store.(contactRegistration); already {
		return nil, c.Stale
	}
	return contactRegistration{RegistrationStore: store, authority: a}, nil
}

func (a *ContactAuthority) BindEnrollment(w EnrollmentWriter) (EnrollmentWriter, error) {
	if a == nil || w.Primary != a.db || w.Environment != a.env || missingReceiver(w.Trust) || missingReceiver(w.Authority) {
		return EnrollmentWriter{}, c.Unavailable
	}
	store, err := a.Registration(w.Store)
	if err != nil {
		return EnrollmentWriter{}, err
	}
	w.Store = store
	return w, nil
}

func (s contactRegistration) Claim(ctx context.Context, tx *sql.Tx, env, flow, op string) (control.Snapshot, control.Enroll, bool, error) {
	if !s.authority.live(ctx, env) || tx == nil || !token.MatchString(flow) || !token.MatchString(op) {
		return control.Snapshot{}, control.Enroll{}, false, c.Denied
	}
	snapshot, in, committed, err := s.RegistrationStore.Claim(ctx, tx, env, flow, op)
	if err != nil || !s.authority.live(ctx, env) {
		return control.Snapshot{}, control.Enroll{}, false, c.Denied
	}
	return snapshot, in, committed, nil
}

func (s contactRegistration) StageRegistration(ctx context.Context, tx *sql.Tx, env, flow, op string, plan control.RegistrationPlan) (string, time.Time, error) {
	if !s.authority.live(ctx, env) || tx == nil || !token.MatchString(flow) || !token.MatchString(op) {
		return "", time.Time{}, c.Denied
	}
	room, until, err := s.RegistrationStore.StageRegistration(ctx, tx, env, flow, op, plan)
	if err != nil || !s.authority.live(ctx, env) {
		return "", time.Time{}, c.Unavailable
	}
	if !plan.Pending {
		if err = s.authority.joins.StageRegistration(ctx, tx, env, flow, op, plan); err != nil {
			return "", time.Time{}, err
		}
	}
	if !s.authority.live(ctx, env) {
		return "", time.Time{}, c.Unavailable
	}
	return room, until, nil
}

func (a *ContactAuthority) Joins() *contacts.JoinRows {
	if a == nil || a.current == nil || !a.current() {
		return nil
	}
	return a.joins
}

// Next gates the existing ChatNext stream. Suppressed matches are durably
// classified before the original claim is consumed. A provider failure
// releases its claim without acknowledgement or any implicit retry.
func (a *ContactAuthority) Next(ctx context.Context, env string) (r.ChatClaim, error) {
	for a.live(ctx, env) {
		claim, err := a.stream.Next(ctx, env)
		live := func() bool { return a.live(ctx, env) && claim.Current != nil && claim.Current() && a.live(ctx, env) }
		release := func() {
			if claim.Release != nil {
				claim.Release()
			}
		}
		if err != nil || claim.Release == nil || claim.Finish == nil || !live() {
			release()
			return r.ChatClaim{}, c.Unavailable
		}
		bound := claim
		bound.Current = live
		bound.Finish = func(work context.Context) error {
			if !live() || !a.live(work, env) {
				return c.Unavailable
			}
			return claim.Finish(work)
		}
		e := claim.Event
		if e.Kind != "join" {
			if strings.HasPrefix(e.ID, "cj_") && e.Kind != "stage" {
				release()
				return r.ChatClaim{}, c.Denied
			}
			return bound, nil
		}
		if !strings.HasPrefix(e.ID, "cj_") || e.Ticket != (devices.Ticket{}) || e.Revision != 0 {
			release()
			return r.ChatClaim{}, c.Denied
		}
		deliver, err := a.joins.Eligible(ctx, e.ID, live)
		if err != nil || !live() {
			release()
			return r.ChatClaim{}, c.Unavailable
		}
		if deliver {
			return bound, nil
		}
		err = bound.Finish(ctx)
		release()
		if err != nil || !a.live(ctx, env) {
			return r.ChatClaim{}, c.Unavailable
		}
	}
	return r.ChatClaim{}, c.Unavailable
}
