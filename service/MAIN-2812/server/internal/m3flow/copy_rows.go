package m3flow

import (
	"context"
	"database/sql"
	"reflect"

	c "ultratel.local/chat/internal/chatcore"
	flow "ultratel.local/chat/internal/chatflow"
	m "ultratel.local/chat/internal/messages"
)

// SQLCopies is immutable when installed in PrivateRoutes. Only CommitCopy
// can bind a new operation after current-session and replay checks.
type SQLCopies struct {
	Rooms RoomRows
	lease *copyReservation
}

type copyReservation struct {
	tx             *sql.Tx
	actor          c.Actor
	cmd            c.Command
	started, ready bool
	input          CopyInput
	claim          copyDelivery
	state          flow.State
	boundary       Boundary
}

var _ CopyRows = (*SQLCopies)(nil)
var _ copyBinder = (*SQLCopies)(nil)

func (v *SQLCopies) bindCopy(ctx context.Context, tx *sql.Tx, a c.Actor, cmd c.Command) (CopyRows, LockReference, error) {
	if v == nil || !v.Rooms.Configured() || v.lease != nil || nilObjectDependency(ctx) || ctx.Err() != nil || tx == nil ||
		!validSession(a) || cmd.Actor != a.Key() || cmd.Kind != "copyMessage" || !privateHeaderValid(cmd.ID, 512) || !copyHTTPID.MatchString(cmd.Resource) {
		return nil, nil, c.Denied
	}
	scoped := &SQLCopies{Rooms: v.Rooms, lease: &copyReservation{tx: tx, actor: a, cmd: cmd}}
	return scoped, lockCopyEnvelope, nil
}

func (v *SQLCopies) bound(ctx context.Context, tx *sql.Tx, a c.Actor, in CopyInput) bool {
	if v == nil || v.lease == nil || nilObjectDependency(ctx) || ctx.Err() != nil || tx == nil || tx != v.lease.tx || !validSession(a) || !validCopyInput(in) {
		return false
	}
	l := v.lease
	expected, err := copyCommand(a.Ticket, l.cmd.ID, in)
	return err == nil && expected == l.cmd && a.Ticket == l.actor.Ticket && a.At.Equal(l.actor.At)
}

func (v *SQLCopies) PrepareCopy(ctx context.Context, tx *sql.Tx, a c.Actor, in CopyInput, src m.Message) (flow.State, Boundary, error) {
	fail := func(err error) (flow.State, Boundary, error) { return flow.State{}, Boundary{}, err }
	if !v.bound(ctx, tx, a, in) || v.lease.started {
		return fail(c.Denied)
	}
	l := v.lease
	l.started = true
	if err := v.Rooms.authorize(ctx, tx, a.Key(), ""); err != nil {
		return fail(err)
	}
	fresh, err := v.Rooms.refresh(ctx, tx, a)
	if err != nil {
		return fail(err)
	}
	claim, err := v.Rooms.copyGrant(ctx, tx, fresh, l.cmd, in, src)
	if err != nil {
		return fail(err)
	}
	seq, err := v.Rooms.ReserveSequence(ctx, tx, in.Target, claim.ToVersion)
	if err != nil {
		return fail(err)
	}
	id, err := c.NewEventID()
	if err != nil || id == src.ID {
		return fail(c.Unavailable)
	}
	event, err := c.NewEventID()
	if err != nil || event == id {
		return fail(c.Unavailable)
	}
	alloc := m.Allocation{ID: id, Seq: seq}
	state, boundary, err := v.Rooms.copySnapshot(ctx, tx, fresh, in, src, claim, alloc, event)
	if err != nil {
		return fail(err)
	}
	// Retain the locked grant, allocation and independent state needed for
	// the last check. No state escapes to the shared provider.
	l.input, l.claim, l.state, l.boundary, l.ready = in, claim, state, boundary, true
	return state, boundary, nil
}

func (v *SQLCopies) CheckCopy(ctx context.Context, tx *sql.Tx, a c.Actor, in CopyInput, src m.Message) error {
	if !v.bound(ctx, tx, a, in) || !v.lease.ready || in != v.lease.input {
		return c.Denied
	}
	l := v.lease
	l.ready = false
	if err := v.Rooms.authorize(ctx, tx, a.Key(), ""); err != nil {
		return err
	}
	fresh, err := v.Rooms.refresh(ctx, tx, a)
	if err != nil {
		return err
	}
	claim, err := v.Rooms.copyGrant(ctx, tx, fresh, l.cmd, in, src)
	if err != nil || !reflect.DeepEqual(claim, l.claim) {
		return c.Denied
	}
	state, boundary, err := v.Rooms.copySnapshot(ctx, tx, fresh, in, src, claim, l.state.Allocation, l.state.EventID)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(l.state, state) || !reflect.DeepEqual(l.boundary, boundary) {
		return c.Stale
	}
	// Sample again after all row and key-provider waits. Expiry is based on
	// SQLAtom's original accepted-at time, never extended by the wait.
	current, err := v.Rooms.refresh(ctx, tx, fresh)
	if err != nil {
		return err
	}
	if err = copyAllowed(current, in, src, claim, state, boundary); err != nil {
		return err
	}
	end, err := state.Policy.Expiry(in.Target, state.Allocation.Seq, l.actor.At, boundary.Limits.TTL["message"])
	if err != nil || !end.IsZero() && !end.After(current.At) {
		return c.Denied
	}
	if err = v.Rooms.consumeCopy(ctx, tx, current, claim, state.EventID, state.Allocation); err != nil {
		return err
	}
	// The issuer, CAS and lease update may all block. Roll the transaction
	// back if the actor, source, target or lease expired while waiting.
	last, err := v.Rooms.refresh(ctx, tx, current)
	if err != nil || !last.At.Before(claim.Until) || !end.IsZero() && !last.At.Before(end) {
		return c.Denied
	}
	return copyAllowed(last, in, src, claim, state, boundary)
}

func (v *SQLCopies) CheckCopyReplay(ctx context.Context, tx *sql.Tx, a c.Actor, prior c.Receipt) error {
	if v == nil || v.lease != nil || !v.Rooms.Configured() || nilObjectDependency(ctx) || ctx.Err() != nil || tx == nil || !validSession(a) {
		return c.Denied
	}
	if err := v.Rooms.authorize(ctx, tx, a.Key(), ""); err != nil {
		return err
	}
	return v.Rooms.CheckCopyReplay(ctx, tx, a, prior)
}
