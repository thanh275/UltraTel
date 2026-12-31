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
	m "ultratel.local/chat/internal/messages"
	s "ultratel.local/chat/internal/sync"
)

type CopyInput struct {
	Source, Chat, Target, Envelope string
	Revision                       uint64
	ShowAuthor                     bool
}

// CopyRows must use only the supplied transaction. PrepareCopy locks both rooms
// and grants through commit, supplies current policy, forwarding class and quota,
// reserves a unique allocation and event, and enforces single use of the new
// envelope. CheckCopy rechecks both rooms' rights, expiry and the locked snapshot
// against trusted current time immediately before insertion. Neither method may
// commit, perform external writes or mutate the supplied source snapshot.
type CopyRows interface {
	PrepareCopy(context.Context, *sql.Tx, c.Actor, CopyInput, m.Message) (flow.State, Boundary, error)
	CheckCopy(context.Context, *sql.Tx, c.Actor, CopyInput, m.Message) error
}

type copyLease struct {
	c.Transaction
	ctx      context.Context
	tx       *sql.Tx
	rows     CopyRows
	actor    c.Actor
	key      string
	input    CopyInput
	request  flow.Request
	state    flow.State
	boundary Boundary
	used     bool
}

func (l *copyLease) Within(k c.Key, id string, apply func(c.Transaction) error) error {
	if l.used || apply == nil || k != l.actor.Key() || id != l.key || l.ctx.Err() != nil {
		return c.Unavailable
	}
	l.used = true
	return apply(l)
}

func (l *copyLease) Context(t devices.Ticket) (c.Actor, error) {
	if t != l.actor.Ticket {
		return c.Actor{}, c.Denied
	}
	return l.actor, nil
}

func (l *copyLease) Previous() (c.Receipt, bool, error) {
	return c.Receipt{}, false, nil
}

func (l *copyLease) ResolveSend(a c.Actor, in flow.Request) (flow.State, error) {
	if a.Ticket != l.actor.Ticket || in != l.request {
		return flow.State{}, c.Denied
	}
	return l.state, nil
}

func (l *copyLease) Boundary(a c.Actor, in flow.Request) (Boundary, error) {
	if a.Ticket != l.actor.Ticket || in != l.request {
		return Boundary{}, c.Denied
	}
	return l.boundary, nil
}

func (l *copyLease) StoreSend(msg m.Message, draft *s.Draft) error {
	if l.ctx.Err() != nil {
		return c.Unavailable
	}
	src := l.state.Original
	var attribution c.Key
	if l.input.ShowAuthor {
		attribution = src.Author
	}
	alloc := l.state.Allocation
	if draft != nil || msg.ID != alloc.ID || msg.ID == src.ID || msg.Seq != alloc.Seq ||
		msg.Version != 1 || msg.Policy != alloc.Policy || msg.ClientID != l.key ||
		msg.Room != l.input.Target || msg.Author != l.actor.Key() || msg.Kind != src.Kind ||
		msg.Body != l.request.Input.Body || !msg.Body.Bound(l.actor.Key(), l.input.Target, "message") ||
		msg.Media != (m.Reference{}) || msg.Quote != (m.Quote{}) || msg.Attribution != attribution {
		return c.Denied
	}
	if err := l.rows.CheckCopy(l.ctx, l.tx, l.actor, l.input, *src); err != nil {
		return err
	}
	return (m.MessageRows{Ctx: l.ctx, Tx: l.tx}).Store(0, msg)
}

// A provider can bind a fresh one-transaction adapter to the authenticated
// operation. The shared route never stores a ticket, operation or reservation.
type copyBinder interface {
	bindCopy(context.Context, *sql.Tx, c.Actor, c.Command) (CopyRows, LockReference, error)
}

func copyCommand(t devices.Ticket, key string, in CopyInput) (c.Command, error) {
	encoded, err := json.Marshal(struct {
		Input  CopyInput
		Ticket devices.Ticket
	}{in, t})
	if err != nil {
		return c.Command{}, c.Invalid
	}
	digest := sha256.Sum256(encoded)
	clear(encoded)
	cmd := c.Command{
		Actor: c.Key{ID: t.Scope.Account, Generation: t.Scope.Generation},
		ID:    key, Kind: "copyMessage", Resource: in.Target, ContentBinding: hex.EncodeToString(digest[:]),
	}

	return cmd, nil
}

func (api M2API) CommitCopy(ctx context.Context, t devices.Ticket, key string, in CopyInput, rows CopyRows) (c.Receipt, error) {
	var result c.Receipt
	if nilObjectDependency(ctx) || ctx.Err() != nil || api.DB == nil ||
		nilObjectDependency(api.Authority) || nilObjectDependency(rows) {
		return result, c.Unavailable
	}
	for _, id := range []string{key, in.Source, in.Chat, in.Target, in.Envelope, t.Scope.Account, t.Scope.Device, t.Session} {
		if id == "" || len(id) > 512 || !utf8.ValidString(id) || strings.TrimSpace(id) != id || strings.ContainsAny(id, "\x00\r\n") {
			return result, c.Invalid
		}
	}
	if in.Revision == 0 || in.Revision > 1<<53-1 || !t.Scope.Valid() || t.Scope.Generation == 0 || t.Scope.PinEpoch == 0 || t.Epoch == 0 {
		return result, c.Invalid
	}
	cmd, err := copyCommand(t, key, in)
	if err != nil {
		return result, err
	}
	atom := c.SQLAtom{DB: api.DB, Ctx: ctx, Access: api.Authority, Bind: func(tx *sql.Tx, row c.Transaction) c.Transaction {
		return profileCommitTx{row, tx}
	}}
	err = atom.Within(cmd.Actor, key, func(raw c.Transaction) error {
		tx := raw.(profileCommitTx)
		a, e := tx.Context(t)
		if e != nil || a.Ticket != t || a.Key() != cmd.Actor || a.Authorize() != nil {
			return c.Denied
		}
		prior, found, e := tx.Previous()
		if e != nil {
			return e
		}
		if ctx.Err() != nil {
			return c.Unavailable
		}
		if found {
			if prior.Command != cmd || prior.EventID == "" || prior.Subject == "" || prior.Seq == 0 || prior.Revision == 0 || prior.At.IsZero() {
				return c.Stale
			}
			replay, ok := rows.(interface {
				CheckCopyReplay(context.Context, *sql.Tx, c.Actor, c.Receipt) error
			})
			if !ok || replay.CheckCopyReplay(ctx, tx.tx, a, prior) != nil || ctx.Err() != nil {
				return c.Denied
			}
			result = prior
			return nil
		}
		src, e := (m.MessageRows{Ctx: ctx, Tx: tx.tx}).Load(in.Chat, in.Source)
		if e != nil {
			return e
		}
		if src.Version != in.Revision {
			return c.Stale
		}
		switch src.Kind {
		case "text", "contact", "location", "poll":
		default:
			return c.Denied
		}
		if src.Media != (m.Reference{}) || in.Envelope == src.Body.Ref {
			return c.Denied
		}
		lookup := LockSQLReference
		scoped := rows
		if binder, ok := rows.(copyBinder); ok {
			scoped, lookup, e = binder.bindCopy(ctx, tx.tx, a, cmd)
			if e != nil || nilObjectDependency(scoped) || lookup == nil {
				return c.Denied
			}
		}
		body, e := (RefRows{Ctx: ctx, Tx: tx.tx, Lookup: lookup}).Envelope(a, in.Target, "message", in.Envelope)
		if e != nil {
			return e
		}
		if body.Ref != in.Envelope || !body.Bound(a.Key(), in.Target, "message") {
			return c.Denied
		}
		if ctx.Err() != nil {
			return c.Unavailable
		}
		st, boundary, e := scoped.PrepareCopy(ctx, tx.tx, a, in, src)
		if e != nil {
			return e
		}
		if st.From.ID != in.Chat || st.Room.ID != in.Target || !src.Live(a, st.From) {
			return c.Denied
		}
		st.Original = &src
		req := flow.Request{
			Room:     in.Target,
			Input:    m.Input{ClientID: key, Kind: src.Kind, Body: body, RoomVersion: st.Room.Version},
			CopyRoom: in.Chat, CopyID: in.Source, CopyVersion: in.Revision, ShowAuthor: in.ShowAuthor,
		}
		lease := &copyLease{
			Transaction: tx.Transaction, ctx: ctx, tx: tx.tx, rows: scoped, actor: a,
			key: key, input: in, request: req, state: st, boundary: boundary,
		}
		result, e = Send(lease, t, cmd, req)
		if e != nil {
			return e
		}
		return ctx.Err()
	})
	if err != nil {
		return c.Receipt{}, searchWindowError(err)
	}
	return result, nil
}
