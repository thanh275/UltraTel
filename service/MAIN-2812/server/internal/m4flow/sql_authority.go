package m4flow

import (
	"context"
	"database/sql"
	"time"

	"ultratel.local/chat/internal/calls"
	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
	"ultratel.local/chat/internal/rtc"
)

// CallRows is a trusted host adapter. All methods use only the supplied
// transaction and perform no network I/O.
type CallRows interface {
	Load(context.Context, *sql.Tx) (map[string]calls.Call, map[string]calls.Entry, error)
	// Resolve loads fresh authority, including the registry, time and control proofs.
	Resolve(context.Context, *sql.Tx, devices.Ticket, c.Command) (Snapshot, error)
	// Stage independently reauthorizes the exact command against current actor,
	// device, session or leg/protected control, rights and versions. It stages
	// calls, history, the RT barrier and outbox atomically, never raw grants.
	Stage(context.Context, *sql.Tx, c.Command, Delta) (string, error)
}

// sqlCalls is accessed only under the Ledger mutex.
type sqlCalls struct {
	db     *sql.DB
	rows   CallRows
	mark   writerMark
	failed bool
}

var _ Authority = (*sqlCalls)(nil)

func callSQLError(err error) error {
	switch err {
	case c.Denied, c.Invalid, c.Stale, c.Unavailable:
		return err
	default:
		return c.Unavailable
	}
}

func (a *sqlCalls) begin(ctx context.Context) (*sql.Tx, error) {
	if a == nil || a.failed || a.db == nil || a.rows == nil {
		return nil, c.Unavailable
	}
	if r, ok := a.rows.(*NativeRows); ok && (!r.ready(ctx) || r.db != a.db) {
		return nil, c.Unavailable
	}
	tx, err := a.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return nil, c.Unavailable
	}
	mark, err := lockWriter(ctx, tx)
	if err != nil {
		_ = tx.Rollback()
		return nil, callSQLError(err)
	}
	if mark != a.mark {
		_ = tx.Rollback()
		return nil, c.Stale
	}
	return tx, nil
}

func (a *sqlCalls) Resolve(ticket devices.Ticket, cmd c.Command) (Snapshot, error) {
	if a == nil {
		return Snapshot{}, c.Unavailable
	}
	parent := context.Background()
	if r, ok := a.rows.(*NativeRows); ok {
		if !r.ready(parent) {
			return Snapshot{}, c.Unavailable
		}
		parent = r.life
		if q := r.requests.lookup(ticket, cmd); q.live() {
			parent = q.ctx
		}
	}
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	tx, err := a.begin(ctx)
	if err != nil {
		return Snapshot{}, err
	}
	defer tx.Rollback()
	s, err := a.rows.Resolve(ctx, tx, ticket, cmd)
	if err != nil {
		return Snapshot{}, callSQLError(err)
	}
	actor := s.Actor
	if !cmd.Actor.Valid() || actor.Key() != cmd.Actor || actor.Ticket != ticket || actor.At.IsZero() {
		return Snapshot{}, c.Denied
	}
	// A protected leg may remain controllable while chat is locked.
	id := ticket.Scope.Device
	device, ok := actor.Registry.Machines[id]
	if !ok || id == "" || actor.Registry.Scope(id) != ticket.Scope || device.ID != id || device.Revoked || ticket.Session == "" || device.Session != ticket.Session || device.Epoch != ticket.Epoch {
		return Snapshot{}, c.Denied
	}
	// This read cannot produce an ambiguous operation receipt. An expired
	// request must not disable the entire writer.
	if err := tx.Commit(); err != nil {
		if _, native := a.rows.(*NativeRows); !native {
			a.failed = true
		}
		return Snapshot{}, c.Unavailable
	}
	if r, ok := a.rows.(*NativeRows); ok && !r.ready(ctx) {
		return Snapshot{}, c.Denied
	}
	return s, nil
}

func (a *sqlCalls) Commit(cmd c.Command, d Delta) (string, error) {
	return a.commitObserved(cmd, d, nil)
}

// Called with the RT observation held only for connected and reportMedia.
// Do not place the observation into a delta or a SQL callback.
func (a *sqlCalls) commitObserved(cmd c.Command, d Delta, observed *rtc.Observation) (string, error) {
	if a == nil {
		return "", c.Unavailable
	}
	parent := context.Background()
	if r, ok := a.rows.(*NativeRows); ok && d.control == nil {
		q := d.request
		if !r.admitted(q, cmd) {
			return "", c.Denied
		}
		if cmd.Kind == "issueCallGrant" {
			// Typed equality rejects malformed time/location or string aliases even
			// when a lossy encoder would have produced the same serialized bytes.
			original, err := replayNative(q.original, q.in)
			if err != nil || original.Grant == nil || d.Grant == nil || *original.Grant != *d.Grant {
				return "", c.Denied
			}
		}
		parent = q.ctx
	}
	if d.control != nil {
		if !d.control.live() {
			return "", c.Denied
		}
		parent = d.control.ctx
	}
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	tx, err := a.begin(ctx)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	// A replay compares the issued value without handing a raw media
	// grant to a storage adapter. The digest stays in process only.
	if d.grantDigest != ([32]byte{}) {
		return "", c.Invalid
	}
	if d.Grant != nil {
		if cmd.Kind != "issueCallGrant" || d.control != nil {
			return "", c.Invalid
		}
		hash := nativeDigest("issued", *d.Grant)
		if len(hash) != 32 {
			return "", c.Invalid
		}
		copy(d.grantDigest[:], hash)
	}
	d.Grant = nil
	var staged nativeStage
	var event string
	if r, ok := a.rows.(*NativeRows); ok {
		event, err = r.stage(ctx, tx, cmd, d, &staged)
	} else {
		event, err = a.rows.Stage(ctx, tx, cmd, d)
	}
	if err != nil {
		return "", callSQLError(err)
	}
	next, err := a.mark.advance(ctx, tx, cmd, d.Sequence, event)
	if err != nil {
		return "", callSQLError(err)
	}
	if r, ok := a.rows.(*NativeRows); ok && !r.beforeCommit(ctx, tx, cmd, d, event, staged, next, observed) {
		return "", c.Stale
	}
	if err := tx.Commit(); err != nil {
		a.failed = true
		return "", c.Unavailable
	}
	a.mark = next
	return event, nil
}
