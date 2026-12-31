package m3flow

import (
	"context"
	"database/sql"
	"errors"
	"time"

	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
	"ultratel.local/chat/internal/media"
	"ultratel.local/chat/internal/messages"
	"ultratel.local/chat/internal/quota"
)

// OpenPublication binds a trusted store to the caller's transaction. In a
// quota-fenced host, the wrapper performs the book and hold CAS. The inner
// WriteMedia must not repeat it and must stage independent scope grants via
// ObjectReadRows.GrantRead, owner-only hides, expiry index and outbox in the
// same transaction. It must never duplicate the reference or message, commit,
// expose the transaction or perform I/O outside it.
type OpenPublication func(context.Context, *sql.Tx, Publication) (media.Tx, error)

type publicationTx struct {
	c.Transaction
	ctx    context.Context
	tx     *sql.Tx
	open   OpenPublication
	p      Publication
	ticket devices.Ticket
	cmd    c.Command
	store  media.Tx
	state  media.Context
	ready  bool
	wrote  bool
}

func (u *publicationTx) Previous() (c.Receipt, bool, error) {
	r, found, err := u.Transaction.Previous()
	if err != nil {
		return c.Receipt{}, false, err
	}
	if found && (r.Command != u.cmd || r.Subject == "" || r.EventID == "" || r.Seq == 0) {
		return c.Receipt{}, false, c.Stale
	}
	u.ready = !found
	return r, found, nil
}

func (u *publicationTx) LoadMedia(a c.Actor, cmd c.Command) (media.Context, messages.Input, error) {
	if !u.ready || a.Ticket != u.ticket || a.Key() != u.cmd.Actor || a.Authorize() != nil || cmd != u.cmd {
		return media.Context{}, messages.Input{}, c.Denied
	}
	u.ready = false
	if u.ctx.Err() != nil {
		return media.Context{}, messages.Input{}, c.Unavailable
	}
	store, err := u.open(u.ctx, u.tx, u.p)
	if err != nil {
		return media.Context{}, messages.Input{}, err
	}
	if store == nil {
		return media.Context{}, messages.Input{}, c.Unavailable
	}
	st, in, err := store.LoadMedia(a, cmd)
	if err != nil {
		return media.Context{}, messages.Input{}, err
	}
	if !u.p.matches(a, cmd, st, in) || st.Event == "" || st.Allocation.ID == "" || st.Allocation.Seq == 0 {
		return media.Context{}, messages.Input{}, c.Stale
	}
	u.store, u.state = store, st
	return st, in, nil
}

func (u *publicationTx) WriteMedia(v media.Commit) error {
	if u.store == nil || u.wrote || u.ctx.Err() != nil {
		return c.Unavailable
	}
	store := u.store
	u.store = nil
	st, msg, ref := u.state, v.Message, v.Reference
	if msg.ClientID != u.cmd.ID || msg.Author != u.cmd.Actor || msg.Room != u.p.Room ||
		msg.ID != st.Allocation.ID || msg.Seq != st.Allocation.Seq || msg.Policy != st.Allocation.Policy ||
		msg.Version != 1 || msg.Kind != st.Object.Kind || msg.Body.Ref != u.p.Envelope ||
		msg.Media.Grant != st.Ref || msg.Media.Object != u.p.Object ||
		ref.ID != st.Ref || ref.ID == u.p.Source || ref.Object != u.p.Object ||
		ref.Room != msg.Room || ref.Message != msg.ID || ref.Seq != msg.Seq ||
		ref.Version != 1 || !ref.Expires.Equal(msg.Expires) || v.Book.Owner != u.cmd.Actor ||
		v.Album != u.p.Album || st.Event == "" {
		return c.Stale
	}
	rows := messages.MessageRows{Ctx: u.ctx, Tx: u.tx}
	if err := rows.Store(0, msg); err != nil {
		return err
	}
	if err := u.storeReference(v); err != nil {
		return err
	}
	if err := store.WriteMedia(v); err != nil {
		return err
	}
	u.wrote = true
	return nil
}

func (u *publicationTx) storeReference(v media.Commit) error {
	msg, ref := v.Message, v.Reference
	if ref.Version != 1 || ref.Revoked || len(ref.Hidden) != 0 ||
		msg.Removed || msg.Gone(msg.Sent) || len(msg.Hidden) != 0 ||
		ref.Room == "" || ref.Room != msg.Room || ref.ID == "" || ref.ID != msg.Media.Grant ||
		ref.Seq == 0 || ref.Seq != msg.Seq || ref.Object == "" || ref.Object != msg.Media.Object ||
		ref.Message == "" || ref.Message != msg.ID || !ref.Expires.Equal(msg.Expires) {
		return c.Stale
	}
	var expires any
	if !ref.Expires.IsZero() {
		expires = ref.Expires.UTC().Truncate(time.Microsecond)
	}
	result, err := u.tx.ExecContext(u.ctx, `INSERT INTO m2.object_refs
		(room, ref, message_id, seq, version, object_id, expires, revoked)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
		ref.Room, ref.ID, ref.Message, ref.Seq, ref.Version, ref.Object, expires, ref.Revoked)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return c.Stale
	}
	return nil
}

func (u *publicationTx) Record(r c.Receipt, changes []c.Change) error {
	if !u.wrote || r.Command != u.cmd || r.Subject != u.state.Allocation.ID ||
		r.EventID != u.state.Event || r.Seq != u.state.Allocation.Seq || r.Revision != 1 {
		return c.Stale
	}
	if u.ctx.Err() != nil {
		return c.Unavailable
	}
	return u.Transaction.Record(r, changes)
}

func (api M2API) PublishMedia(ctx context.Context, t devices.Ticket, key string, p Publication, open OpenPublication) (c.Receipt, error) {
	cmd, err := p.Command(t, key)
	if err != nil {
		return c.Receipt{}, err
	}
	if ctx == nil || ctx.Err() != nil || api.DB == nil || api.Authority == nil || open == nil {
		return c.Receipt{}, c.Unavailable
	}
	atom := c.SQLAtom{
		DB: api.DB, Ctx: ctx, Access: api.Authority,
		Bind: func(tx *sql.Tx, raw c.Transaction) c.Transaction {
			if tx == nil || raw == nil {
				return nil
			}
			return &publicationTx{
				Transaction: raw, ctx: ctx, tx: tx, open: open,
				p: p, ticket: t, cmd: cmd,
			}
		},
	}
	r, err := media.Publish(atom, t, cmd)
	if ctx.Err() != nil {
		return c.Receipt{}, c.Unavailable
	}
	if err != nil {
		for _, allowed := range []error{c.Denied, c.Invalid, c.Stale, quota.Insufficient} {
			if errors.Is(err, allowed) {
				return c.Receipt{}, allowed
			}
		}
		return c.Receipt{}, c.Unavailable
	}
	if r.Command != cmd || r.Seq == 0 || r.Revision != 1 || r.EventID == "" || r.Subject == "" || r.At.IsZero() {
		return c.Receipt{}, c.Unavailable
	}
	return r, nil
}
