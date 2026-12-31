package control

import (
	"context"
	"database/sql"
	"reflect"
	"time"

	"ultratel.local/chat/internal/access"
	"ultratel.local/chat/internal/devices"
	"ultratel.local/chat/internal/identity"
	"ultratel.local/chat/internal/notify"
)

// LockedPIN is trusted server state for one operation, never a wire payload.
// Proof and Binding are single-use authorities bound to the locked transaction.
type LockedPIN struct {
	Input    Input
	Snapshot Snapshot
	At       time.Time
	EventID  string
	Proof    access.Verifier
	Binding  DeviceRecognition
}

// BoundPINRows must use the supplied context and transaction under locks for
// every claim, deduplication, reservation, proof and authority call, write and
// conditional check. No network calls, delivery or independent transactions.
// LockPIN authenticates enrollment and device, uniquely claims a fresh operation
// and binds its exact input, canonical time and unique stable server event ID.
// Reject replays without returning cached replies. Keep locks through commit.
// SavePIN conditionally persists the complete mutation, receipt, events and both
// original outbox plans atomically, including recognition of a pending device
// created on a wrong PIN. Its final CAS must affect exactly one operation row.
// RequirePIN rechecks the exact binding and result against live post-write state,
// including generation, policy, session, expiry and revocation, under those locks.
type BoundPINRows interface {
	LockPIN(context.Context, *sql.Tx, string) (LockedPIN, error)
	SavePIN(context.Context, *sql.Tx, string, Mutation, []notify.PINAlert, []LoginNotice) (int64, error)
	RequirePIN(context.Context, *sql.Tx, string, Input, Result) (bool, error)
}

func missingPINValue(v interface{}) bool {
	if v == nil {
		return true
	}
	r := reflect.ValueOf(v)
	switch r.Kind() {
	case reflect.Chan, reflect.Func, reflect.Map, reflect.Ptr, reflect.Slice:
		return r.IsNil()
	}
	return false
}

// lockedPINLogin is synchronous and single-use within CommitBoundPIN.
type lockedPINLogin struct {
	locked   LockedPIN
	called   bool
	mutation Mutation
	alerts   []notify.PINAlert
	notices  []LoginNotice
}

func (s *lockedPINLogin) OnceLogin(in Input, apply func(Snapshot, time.Time, string) (Mutation, []notify.PINAlert, []LoginNotice, error)) (Result, error) {
	if s == nil || s.called || in != s.locked.Input || apply == nil {
		return Result{}, identity.Unavailable
	}
	s.called = true
	snapshot := s.locked.Snapshot
	snapshot.Registry = snapshot.Registry.Copy()
	m, alerts, notices, err := apply(snapshot, s.locked.At, s.locked.EventID)
	if err != nil {
		return Result{}, identity.Unavailable
	}
	s.mutation, s.alerts, s.notices = m, alerts, notices
	return m.Reply, nil
}

func (s *lockedPINLogin) validReply(reply Result) bool {
	if !s.called || reply != s.mutation.Reply {
		return false
	}
	in := s.locked.Input
	r := s.mutation.Next.Registry
	if r.Scope(in.Scope.Device) != in.Scope {
		return false
	}
	if reply.Status != access.Open && reply.Ticket != (devices.Ticket{}) {
		return false
	}
	if reply.Status != access.Restart && reply.Restart != nil {
		return false
	}
	switch reply.Status {
	case access.Open:
		session := in.NewSession
		if session == "" {
			session = in.Current.Session
		}
		return reply.Ticket.Scope == in.Scope && reply.Ticket.Session == session &&
			r.Authorize(reply.Ticket, s.locked.At)
	case access.Restart:
		return reply.Restart != nil && *reply.Restart == (access.Request{Scope: in.Scope, Operation: in.Operation})
	case access.Wrong, access.Timed, access.RemoteLocked:
		return true
	default:
		return false
	}
}

// CommitBoundPIN commits one fresh operation. Never retry an ambiguous commit.
func CommitBoundPIN(ctx context.Context, db *sql.DB, store BoundPINRows, operationID string) (Result, error) {
	if missingPINValue(ctx) || db == nil || missingPINValue(store) || operationID == "" || ctx.Err() != nil {
		return Result{}, identity.Unavailable
	}
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return Result{}, identity.Unavailable
	}
	defer tx.Rollback()

	locked, err := store.LockPIN(ctx, tx, operationID)
	if err != nil || ctx.Err() != nil {
		return Result{}, identity.Unavailable
	}
	in := locked.Input
	r := locked.Snapshot.Registry
	if in.Operation != operationID || !in.Scope.Valid() || r.Scope(in.Scope.Device) != in.Scope ||
		locked.At.IsZero() || locked.EventID == "" || missingPINValue(locked.Proof) {
		return Result{}, identity.Unavailable
	}
	s := &lockedPINLogin{locked: locked}
	var reply Result
	if in.NewSession != "" {
		if in.Current != (devices.Ticket{}) || missingPINValue(locked.Binding) {
			return Result{}, identity.Unavailable
		}
		reply, err = UnlockBoundLogin(s, in, locked.Proof, locked.Binding)
	} else {
		if in.Current.Scope != in.Scope || !r.Current(in.Current) {
			return Result{}, identity.Unavailable
		}
		reply, err = UnlockWithDeviceNotices(s, in, locked.Proof)
	}
	if err != nil || ctx.Err() != nil || !s.validReply(reply) {
		return Result{}, identity.Unavailable
	}
	n, err := store.SavePIN(ctx, tx, operationID, s.mutation, s.alerts, s.notices)
	if err != nil || n != 1 || ctx.Err() != nil {
		return Result{}, identity.Unavailable
	}
	ok, err := store.RequirePIN(ctx, tx, operationID, in, reply)
	if err != nil || !ok || ctx.Err() != nil {
		return Result{}, identity.Unavailable
	}
	if err := tx.Commit(); err != nil {
		return Result{}, identity.Unavailable
	}
	return reply, nil
}
