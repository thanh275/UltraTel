package m3flow

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"strings"
	"unicode/utf8"

	c "ultratel.local/chat/internal/chatcore"
	flow "ultratel.local/chat/internal/chatflow"
	"ultratel.local/chat/internal/devices"
	p "ultratel.local/chat/internal/profile"
	r "ultratel.local/chat/internal/retention"
)

// ClearDomain performs all I/O in the supplied transaction. Hosts maintain A3
// authorization through commit. On deletion, SQL cleanup owns m2.object_refs,
// m2.object_grants and m2.object_leases. Hosts own other grant state, projections,
// indexes, notifications, outbox writes and invalidations in the same transaction.
// They must not repeat the logical charge writes performed by clearCommitTx.
type ClearDomain interface {
	// ResolveClear locks the canonical directory, room, membership and sequence
	// through commit and supplies the trusted high-water mark and a fresh event ID.
	ResolveClear(c.Actor, string) (p.Directory, c.Room, uint64, string, error)
	// StoreClear checks the original room version by CAS and atomically persists
	// the room, tombstone and all invalidations in the cleanup plan.
	StoreClear(c.Room, r.Clean) error
}

type OpenClear func(context.Context, *sql.Tx) (ClearDomain, error)

type clearCommitTx struct {
	c.Transaction
	domain    ClearDomain
	ctx       context.Context
	tx        *sql.Tx
	authority M2Authority
	env       string
	ticket    devices.Ticket
	cmd       c.Command
	version   uint64
	scope     string
	drop      bool
	actor     c.Actor
	room      c.Room
	through   uint64
	attempted bool
	resolved  bool
	stored    bool
}

var _ flow.Clearing = (*clearCommitTx)(nil)

func (x *clearCommitTx) check() error {
	if x.ctx.Err() != nil || x.env == "" || x.authority.Environment() != x.env {
		return c.Unavailable
	}
	if x.actor.Ticket != x.ticket || x.actor.Key() != x.cmd.Actor || x.actor.Authorize() != nil {
		return c.Denied
	}
	return nil
}

func (x *clearCommitTx) ResolveClear(a c.Actor, room string) (p.Directory, c.Room, uint64, string, error) {
	var empty p.Directory
	if x.attempted || room != x.cmd.Resource {
		return empty, c.Room{}, 0, "", c.Stale
	}
	x.attempted = true
	x.actor = a
	if err := x.check(); err != nil {
		return empty, c.Room{}, 0, "", err
	}
	d, current, through, event, err := x.domain.ResolveClear(a, room)
	if err != nil {
		return empty, c.Room{}, 0, "", err
	}
	if err := x.check(); err != nil {
		return empty, c.Room{}, 0, "", err
	}
	if current.ID != room || current.Version != x.version || current.Version == 0 ||
		current.Version >= 9007199254740991 || through > 9007199254740991 {
		return empty, c.Room{}, 0, "", c.Stale
	}
	x.room, x.through, x.resolved = current, through, true
	return d, current, through, event, nil
}

func (x *clearCommitTx) StoreClear(next c.Room, clean r.Clean) error {
	if !x.resolved || x.stored {
		return c.Stale
	}
	x.stored = true
	if err := x.check(); err != nil {
		return err
	}
	expected, plan, err := r.ClearHistory(x.actor, x.room, x.version, x.through, x.scope, x.drop)
	if err != nil {
		return err
	}
	if next.ID != x.cmd.Resource || next.Version != x.version+1 || next.Kind != expected.Kind ||
		len(next.Members) != len(expected.Members) || clean.Marker != plan.Marker ||
		clean.Reference != "" || len(clean.Invalidate) == 0 {
		return c.Stale
	}
	for key, seat := range expected.Members {
		if actual, ok := next.Members[key]; !ok || actual != seat {
			return c.Stale
		}
	}
	if err := x.domain.StoreClear(next, clean); err != nil {
		return err
	}
	if err := x.check(); err != nil {
		return err
	}
	if err := releaseCharges(x.ctx, x.tx, x.env, &x.actor, clean); err != nil {
		return err
	}
	return x.check()
}

func (api M2API) CommitClear(ctx context.Context, t devices.Ticket, key, room string, version uint64, scope string, drop bool, open OpenClear) (c.Receipt, error) {
	if nilObjectDependency(ctx) || ctx.Err() != nil || nilObjectDependency(api.DB) ||
		nilObjectDependency(api.Authority) || nilObjectDependency(open) {
		return c.Receipt{}, c.Unavailable
	}
	if !t.Scope.Valid() || t.Session == "" || t.Epoch == 0 {
		return c.Receipt{}, c.Denied
	}
	if key == "" || len(key) > 512 || !utf8.ValidString(key) || strings.IndexByte(key, 0) >= 0 ||
		room == "" || len(room) > 512 || !utf8.ValidString(room) || strings.IndexByte(room, 0) >= 0 ||
		version == 0 || version >= 9007199254740991 || (scope != "self" && scope != "all") {
		return c.Receipt{}, c.Invalid
	}
	binding, err := json.Marshal(struct {
		Room    string
		Version uint64
		Scope   string
		Drop    bool
	}{room, version, scope, drop})
	if err != nil {
		return c.Receipt{}, searchWindowError(err)
	}
	digest := sha256.Sum256(binding)
	cmd := c.Command{
		Actor: c.Key{ID: t.Scope.Account, Generation: t.Scope.Generation},
		ID: key, Kind: "clearHistory", Resource: room,
		ContentBinding: hex.EncodeToString(digest[:]),
	}
	env := api.Authority.Environment()
	if env == "" || ctx.Err() != nil {
		return c.Receipt{}, c.Unavailable
	}
	store := c.SQLAtom{
		DB: api.DB, Ctx: ctx, Access: api.Authority,
		Bind: func(tx *sql.Tx, row c.Transaction) c.Transaction {
			if tx == nil || ctx.Err() != nil || api.Authority.Environment() != env {
				return nil
			}
			domain, err := open(ctx, tx)
			if err != nil || nilObjectDependency(domain) || ctx.Err() != nil || api.Authority.Environment() != env {
				return nil
			}
			return &clearCommitTx{
				Transaction: row, domain: domain, ctx: ctx, tx: tx,
				authority: api.Authority, env: env, ticket: t, cmd: cmd,
				version: version, scope: scope, drop: drop,
			}
		},
	}
	result, err := flow.Clear(store, t, cmd, version, scope, drop)
	if err != nil {
		return c.Receipt{}, searchWindowError(err)
	}
	if ctx.Err() != nil || api.Authority.Environment() != env {
		return c.Receipt{}, c.Unavailable
	}
	if result.Subject != room || result.Revision != version+1 {
		return c.Receipt{}, c.Stale
	}
	return result, nil
}
