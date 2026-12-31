package m3flow

import (
	"context"
	"database/sql"
	"reflect"
	"slices"
	"sync/atomic"
	"time"

	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
	"ultratel.local/chat/internal/media"
	"ultratel.local/chat/internal/quota"
	s "ultratel.local/chat/internal/storage"
)

type finishEvidence struct {
	Command  c.Command
	Request  TransferRequest
	Evidence s.Evidence
	Step     uint64
}

func (v *SQLObjects) unfinished(ctx context.Context, tx *sql.Tx, a c.Actor, id string) (uploadState, media.Context, error) {
	u, err := v.upload(ctx, tx, a, id)
	if err != nil || u.Started == "" || u.Published != "" {
		return uploadState{}, media.Context{}, c.Denied
	}
	st, err := v.pending(ctx, tx, a, u.uploadPlan)
	if err != nil {
		return uploadState{}, media.Context{}, err
	}
	return u, st, nil
}

// InventoryTarget authorizes the private issuer before bucket I/O.
func (v *SQLObjects) InventoryTarget(ctx context.Context, t devices.Ticket, id string) (s.Object, error) {
	var o s.Object
	err := v.within(ctx, t, func(tx *sql.Tx, a c.Actor) (time.Time, error) {
		u, _, err := v.unfinished(ctx, tx, a, id)
		if err != nil || u.Finished != "" {
			return time.Time{}, c.Denied
		}
		o = u.Object
		return o.Expires, nil
	})
	if err != nil {
		return s.Object{}, err
	}
	return o, nil
}

// StageInventory accepts only the independent private verifier's consumed
// inventory receipt. GuardFinish still verifies it again before the SQLAtom.
func (v *SQLObjects) StageInventory(ctx context.Context, t devices.Ticket, key string, o s.Object, b s.Evidence) (string, error) {
	ref, err := c.NewEventID()
	if err != nil {
		return "", c.Unavailable
	}
	r := TransferRequest{Op: "finishObject", Object: o.ID, Inventory: ref}
	cmd, err := r.Command(t, key)
	if err != nil || len(b.Parts) > 10000 {
		return "", c.Invalid
	}
	b.Parts = slices.Clone(b.Parts)
	err = v.within(ctx, t, func(tx *sql.Tx, a c.Actor) (time.Time, error) {
		u, st, err := v.unfinished(ctx, tx, a, o.ID)
		if err != nil || u.Object != o || u.Finished != "" || b.Version != u.Manifest.Version {
			return time.Time{}, c.Denied
		}
		if _, err = s.Complete(a, st.Room, o, v.reads.Zone, b); err != nil {
			return time.Time{}, err
		}
		// The adapter already consumed its short-lived verification receipt.
		// The command proof cannot outlive the upload or hold. GuardFinish
		// obtains independent fresh evidence even for slow multipart uploads.
		end := o.Expires
		return end, v.save(ctx, tx, a, "inventory", ref, "", end, finishEvidence{cmd, r, b, u.Step})
	})
	if err != nil {
		return "", err
	}
	return ref, nil
}

type finishInput struct {
	mediaUpload
	Proof     finishEvidence
	Until     time.Time
	Committed bool
}

func (v *SQLObjects) finish(ctx context.Context, t devices.Ticket, cmd c.Command, r TransferRequest) (finishInput, error) {
	var input finishInput
	want, err := r.Command(t, cmd.ID)
	if err != nil || cmd != want || r.Op != "finishObject" {
		return input, c.Invalid
	}
	err = v.within(ctx, t, func(tx *sql.Tx, a c.Actor) (time.Time, error) {
		u, st, err := v.unfinished(ctx, tx, a, r.Object)
		if err != nil {
			return time.Time{}, err
		}
		end := u.Object.Expires
		if u.Finished != "" {
			// A committed retry may look up the exact current receipt. It never
			// gets a second writable transaction or a second use of the proof.
			done, err := v.completion(ctx, tx, a, u.Finished)
			if err != nil || done.Receipt.Command != cmd || done.Transfer != r {
				return time.Time{}, c.Denied
			}
			replay, err := v.transferResult(ctx, tx, a, done, false)
			if err != nil {
				return time.Time{}, err
			}
			input.mediaUpload, input.Committed = replay, true
			return end, nil
		}
		end, err = v.load(ctx, tx, a, "inventory", r.Inventory, "", &input.Proof, false)
		p := input.Proof
		if err != nil || p.Command != cmd || p.Request != r || p.Step != u.Step || p.Evidence.Version != u.Manifest.Version {
			return time.Time{}, c.Stale
		}
		fresh, err := v.check(ctx, tx, a)
		if err != nil {
			return time.Time{}, err
		}
		room := st.Room
		if room.Kind == c.Group {
			room = st.Members.Room(u.Object.Kind, fresh.At)
		}
		if _, err = s.Complete(fresh, room, u.Object, v.reads.Zone, p.Evidence); err != nil {
			return time.Time{}, err
		}
		input.mediaUpload, input.Until = mediaUpload{fresh, room, u.Object}, end
		return end, nil
	})
	if err != nil {
		return finishInput{}, err
	}
	return input, nil
}

func (v *SQLObjects) FinishSnapshot(ctx context.Context, t devices.Ticket, cmd c.Command, r TransferRequest) (c.Actor, c.Room, s.Object, error) {
	in, err := v.finish(ctx, t, cmd, r)
	return in.Actor, in.Room, in.Object, err
}

type objectCall struct {
	host      *SQLObjects
	ctx, call context.Context
	tx        *sql.Tx
	ticket    devices.Ticket
	cmd       c.Command
	state     atomic.Uint32
}

func (o *objectCall) live() bool {
	return o.tx != nil && o.host.active(o.ctx) && o.host.active(o.call) && o.ctx.Err() == nil
}
func (o *objectCall) begin(a c.Actor, cmd c.Command) bool {
	return o.state.CompareAndSwap(0, 1) && o.live() && a.Ticket == o.ticket && validSession(a) && cmd == o.cmd && cmd.Actor == a.Key()
}

type objectTransfer struct {
	objectCall
	request  TransferRequest
	finish   finishInput
	actor    c.Actor
	upload   uploadState
	event    string
	revision uint64
}

func (v *SQLObjects) Transfer(ctx context.Context, t devices.Ticket, cmd c.Command, r TransferRequest) (OpenTransfer, error) {
	want, err := r.Command(t, cmd.ID)
	if err != nil || cmd != want || !v.Current(ctx, t) {
		return nil, c.Denied
	}
	var in finishInput
	if r.Op == "finishObject" {
		in, err = v.finish(ctx, t, cmd, r)
		if err != nil {
			return nil, err
		}
	}
	var opened atomic.Bool
	return func(call context.Context, tx *sql.Tx, request TransferRequest) (TransferTx, error) {
		if !opened.CompareAndSwap(false, true) || in.Committed || r != request || tx == nil || !v.active(ctx) || !v.active(call) {
			return nil, c.Denied
		}
		return &objectTransfer{objectCall: objectCall{host: v, ctx: ctx, call: call, tx: tx, ticket: t, cmd: cmd}, request: r, finish: in}, nil
	}, nil
}

const partLifetime = 2 * time.Minute

func (o *objectTransfer) LoadTransfer(a c.Actor, cmd c.Command) (UploadState, error) {
	var none UploadState
	if !o.begin(a, cmd) {
		return none, c.Denied
	}
	v, r := o.host, o.request
	current, err := v.check(o.call, o.tx, a)
	if err != nil {
		return none, err
	}
	u, err := v.upload(o.call, o.tx, current, r.Object)
	if err != nil || u.Finished != "" || u.Published != "" || u.Step >= roomLimit {
		return none, c.Stale
	}
	if r.Op == "beginObject" {
		if u.Command != cmd || r != u.Request || u.Step != 0 {
			return none, c.Stale
		}
	} else if u.Step == 0 {
		return none, c.Denied
	}
	st, err := v.pending(o.call, o.tx, current, u.uploadPlan)
	if err != nil {
		return none, err
	}
	event, err := c.NewEventID()
	if err != nil {
		return none, c.Unavailable
	}
	x := UploadState{Media: st, Event: event, Sequence: u.Step + 1}
	if r.Op == "signPart" {
		x.Part, x.Offset, x.Bytes, x.TTL = r.Part, r.Offset, r.Bytes, partLifetime
	}
	if r.Op == "finishObject" {
		var proof finishEvidence
		end, err := v.load(o.call, o.tx, current, "inventory", r.Inventory, "", &proof, true)
		if err != nil || !end.Equal(o.finish.Until) || !reflect.DeepEqual(proof, o.finish.Proof) || proof.Step != u.Step ||
			o.finish.Object != u.Object || o.finish.Actor.Ticket != a.Ticket || a.At.Before(o.finish.Actor.At) {
			return none, c.Denied
		}
		x.Evidence = proof.Evidence
	}
	if !o.live() || !r.matches(a, x) {
		return none, c.Stale
	}
	a.Registry = a.Registry.Copy()
	o.actor, o.upload, o.event, o.revision = a, u, event, st.Balance.Version
	o.state.Store(2)
	return x, nil
}

func (o *objectTransfer) WriteTransfer(out Transfer) error {
	if !o.state.CompareAndSwap(2, 3) || !o.live() {
		return c.Denied
	}
	v, u, r, a := o.host, o.upload, o.request, o.actor
	fresh, err := v.check(o.call, o.tx, a)
	if err != nil {
		return err
	}
	st, err := v.pending(o.call, o.tx, fresh, u.uploadPlan)
	if err != nil || st.Balance.Version != o.revision || !quota.SameBook(st.Balance, out.Book) {
		return c.Stale
	}
	obj := u.Object
	done := objectCompletion{Receipt: c.Receipt{Command: o.cmd, EventID: o.event, Subject: obj.ID, Seq: u.Step + 1, Revision: o.revision, At: a.At.UTC()},
		Transfer: r, Object: obj, RoomVersion: u.RoomVersion, Deadline: obj.Expires}
	bound := obj.Expires
	switch r.Op {
	case "beginObject":
		if out.Permit != (s.Permit{}) {
			return c.Stale
		}
	case "signPart":
		permit, err := s.PutPart(a, st.Room, obj, v.reads.Zone, r.Part, partLifetime)
		if err != nil || permit != out.Permit || permit.Bytes != r.Bytes || permit.Offset != r.Offset || !permit.Until.After(fresh.At) {
			return c.Denied
		}
		handle, err := c.NewEventID()
		if err != nil {
			return c.Unavailable
		}
		done.Permit, done.Deadline, bound = handle, permit.Until, permit.Until
		if err = v.save(o.call, o.tx, a, "put", handle, o.event, bound, putBinding{o.event, obj.ID, r.Part, r.Offset, r.Bytes}); err != nil {
			return err
		}
	case "finishObject":
		if out.Permit != (s.Permit{}) || !o.finish.Until.After(fresh.At) {
			return c.Denied
		}
		done.Object, err = s.Complete(fresh, st.Room, obj, v.reads.Zone, o.finish.Proof.Evidence)
		if err != nil {
			return err
		}
		bound = earlierObjectTime(bound, o.finish.Until)
	default:
		return c.Invalid
	}
	if done.Object != out.Object {
		return c.Stale
	}
	scope, err := readScopeHash(a.Ticket)
	if err != nil {
		return err
	}
	if err = roomExec(o.call, o.tx, `UPDATE authority.object_upload SET step=step+1,
 started=CASE WHEN $6='beginObject' THEN $7 ELSE started END,
 finished=CASE WHEN $6='finishObject' THEN $7 ELSE finished END
 WHERE environment=$1 AND zone=$2 AND object_id=$3 AND scope_hash=$4 AND step=$5 AND finished IS NULL
 AND published IS NULL AND (started IS NULL)=($6='beginObject')`,
		v.rooms.Environment, v.reads.Zone, obj.ID, scope, u.Step, r.Op, o.event); err != nil {
		return err
	}
	if err = v.recordObject(o.call, o.tx, a, done); err != nil {
		return err
	}
	final, err := v.check(o.call, o.tx, fresh)
	if err != nil || !bound.After(final.At) || !o.live() {
		return c.Denied
	}
	_, err = media.Start(final, st)
	return err
}
