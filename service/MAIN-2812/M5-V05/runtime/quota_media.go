package m5runtime

import (
	"context"
	"database/sql"
	"maps"

	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
	"ultratel.local/chat/internal/m3flow"
	"ultratel.local/chat/internal/media"
	"ultratel.local/chat/internal/messages"
	"ultratel.local/chat/internal/quota"
)

type quotaObjectHost struct {
	m3flow.ObjectHost
	f quotaFence
}

func (f quotaFence) objects(host m3flow.ObjectHost) m3flow.ObjectHost {
	if nilChatPort(host) {
		return nil
	}
	return &quotaObjectHost{ObjectHost: host, f: f}
}

type quotaMediaBinding struct {
	f      quotaFence
	ctx    context.Context
	call   context.Context
	tx     *sql.Tx
	ticket devices.Ticket
	cmd    c.Command
}

func (b quotaMediaBinding) active() bool {
	return b.tx != nil && !nilChatPort(b.ctx) && !nilChatPort(b.call) &&
		b.ctx.Err() == nil && b.call.Err() == nil
}

func (b quotaMediaBinding) authorize(a c.Actor, cmd c.Command) error {
	if !b.active() {
		return c.Unavailable
	}
	if a.Ticket != b.ticket || a.Key() != b.cmd.Actor || a.Authorize() != nil {
		return c.Denied
	}
	if cmd != b.cmd {
		return c.Stale
	}
	return nil
}

func (b quotaMediaBinding) validate(a c.Actor, st *media.Context) error {
	if !b.active() {
		return c.Unavailable
	}
	if st.Balance.Owner != a.Key() {
		return c.Stale
	}
	policy, err := b.f.locked(b.call, b.tx, a, &st.Policy)
	if !b.active() {
		return c.Unavailable
	}
	if err != nil {
		return err
	}
	ledger := quota.Ledger{Ctx: b.call, Tx: b.tx, Environment: b.f.environment}
	book, err := ledger.Lock(a)
	if !b.active() {
		return c.Unavailable
	}
	if err != nil {
		return err
	}
	h, ok := book.Holds[st.Hold.ID]
	if !quota.SameBook(book, st.Balance) || !ok || h.Owner != a.Key() ||
		h.Owner != st.Hold.Owner || h.ID != st.Hold.ID || h.Object != st.Hold.Object ||
		h.Kind != st.Hold.Kind || h.Bytes != st.Hold.Bytes || !h.Until.Equal(st.Hold.Until) ||
		!h.Until.After(a.At) {
		return c.Stale
	}
	st.Balance, st.Hold, st.Policy = book, h, policy
	return nil
}

func (h *quotaObjectHost) Transfer(ctx context.Context, t devices.Ticket, cmd c.Command, r m3flow.TransferRequest) (m3flow.OpenTransfer, error) {
	if nilChatPort(ctx) || ctx.Err() != nil {
		return nil, c.Unavailable
	}
	want, err := r.Command(t, cmd.ID)
	if err != nil {
		return nil, err
	}
	if cmd != want {
		return nil, c.Stale
	}
	open, err := h.ObjectHost.Transfer(ctx, t, cmd, r)
	if ctx.Err() != nil {
		return nil, c.Unavailable
	}
	if err != nil {
		return nil, err
	}
	if open == nil {
		return nil, c.Unavailable
	}
	return func(call context.Context, tx *sql.Tx, request m3flow.TransferRequest) (m3flow.TransferTx, error) {
		b := quotaMediaBinding{f: h.f, ctx: ctx, call: call, tx: tx, ticket: t, cmd: cmd}
		if !b.active() {
			return nil, c.Unavailable
		}
		if request != r {
			return nil, c.Stale
		}
		store, err := open(call, tx, request)
		if !b.active() {
			return nil, c.Unavailable
		}
		if err != nil {
			return nil, err
		}
		if nilChatPort(store) {
			return nil, c.Unavailable
		}
		return &quotaTransferTx{TransferTx: store, binding: b}, nil
	}, nil
}

type quotaTransferTx struct {
	m3flow.TransferTx
	binding quotaMediaBinding
}

func (u *quotaTransferTx) LoadTransfer(a c.Actor, cmd c.Command) (m3flow.UploadState, error) {
	if err := u.binding.authorize(a, cmd); err != nil {
		return m3flow.UploadState{}, err
	}
	x, err := u.TransferTx.LoadTransfer(a, cmd)
	if !u.binding.active() {
		return m3flow.UploadState{}, c.Unavailable
	}
	if err != nil {
		return m3flow.UploadState{}, err
	}
	if err := u.binding.validate(a, &x.Media); err != nil {
		return m3flow.UploadState{}, err
	}
	return x, nil
}

func (h *quotaObjectHost) Publication(ctx context.Context, t devices.Ticket, cmd c.Command, p m3flow.Publication) (m3flow.OpenPublication, error) {
	if nilChatPort(ctx) || ctx.Err() != nil {
		return nil, c.Unavailable
	}
	want, err := p.Command(t, cmd.ID)
	if err != nil {
		return nil, err
	}
	if cmd != want {
		return nil, c.Stale
	}
	open, err := h.ObjectHost.Publication(ctx, t, cmd, p)
	if ctx.Err() != nil {
		return nil, c.Unavailable
	}
	if err != nil {
		return nil, err
	}
	if open == nil {
		return nil, c.Unavailable
	}
	return func(call context.Context, tx *sql.Tx, request m3flow.Publication) (media.Tx, error) {
		b := quotaMediaBinding{f: h.f, ctx: ctx, call: call, tx: tx, ticket: t, cmd: cmd}
		if !b.active() {
			return nil, c.Unavailable
		}
		if request != p {
			return nil, c.Stale
		}
		store, err := open(call, tx, request)
		if !b.active() {
			return nil, c.Unavailable
		}
		if err != nil {
			return nil, err
		}
		if nilChatPort(store) {
			return nil, c.Unavailable
		}
		return &quotaPublicationTx{Tx: store, binding: b}, nil
	}, nil
}

type quotaPublicationTx struct {
	media.Tx
	binding quotaMediaBinding
	loaded  bool
	pending *quotaPublicationState
}

type quotaPublicationState struct {
	actor                c.Actor
	policy               quota.Policy
	hold                 quota.Hold
	roomKind, event, ref string
	allocation           messages.Allocation
}

func (u *quotaPublicationTx) LoadMedia(a c.Actor, cmd c.Command) (media.Context, messages.Input, error) {
	if u.loaded {
		return media.Context{}, messages.Input{}, c.Unavailable
	}
	u.loaded = true
	if err := u.binding.authorize(a, cmd); err != nil {
		return media.Context{}, messages.Input{}, err
	}
	st, in, err := u.Tx.LoadMedia(a, cmd)
	if !u.binding.active() {
		return media.Context{}, messages.Input{}, c.Unavailable
	}
	if err != nil {
		return media.Context{}, messages.Input{}, err
	}
	if err := u.binding.validate(a, &st); err != nil {
		return media.Context{}, messages.Input{}, err
	}
	if st.Event == "" || st.Ref == "" || st.Room.ID != cmd.Resource ||
		st.Hold.Object != st.Object.ID || st.Hold.Kind != st.Object.Kind || st.Hold.Bytes != st.Object.Plain {
		return media.Context{}, messages.Input{}, c.Stale
	}
	a.Registry = a.Registry.Copy()
	p := st.Policy
	p.Override = maps.Clone(p.Override)
	p.TTL = maps.Clone(p.TTL)
	if !u.binding.active() {
		return media.Context{}, messages.Input{}, c.Unavailable
	}
	u.pending = &quotaPublicationState{
		actor: a, policy: p, hold: st.Hold, roomKind: st.Room.Kind,
		event: st.Event, ref: st.Ref, allocation: st.Allocation,
	}
	return st, in, nil
}

// WriteMedia owns the book CAS. The trusted inner store must never write the
// ledger again. It stages grants, inventory, owner-only hides and outbox in the
// same transaction. The caller must roll back on any error, without retrying
// this unit or committing partial success.
func (u *quotaPublicationTx) WriteMedia(v media.Commit) error {
	b, st := u.binding, u.pending
	u.pending = nil
	if st == nil || !b.active() {
		return c.Unavailable
	}
	a, h := st.actor, st.hold
	if err := b.authorize(a, b.cmd); err != nil {
		return err
	}
	msg, ref := v.Message, v.Reference
	if h.Owner != a.Key() || v.Book.Owner != a.Key() || msg.Author != a.Key() {
		return c.Denied
	}
	if st.event == "" || st.ref == "" || !h.Until.After(a.At) ||
		msg.ClientID != b.cmd.ID || msg.Room != b.cmd.Resource || msg.ID == "" ||
		msg.ID != st.allocation.ID || msg.Seq == 0 || msg.Seq != st.allocation.Seq ||
		msg.Policy != st.allocation.Policy || msg.Version != 1 || !msg.Sent.Equal(a.At) ||
		msg.Kind != h.Kind || msg.Media.Object != h.Object || msg.Media.Grant != st.ref ||
		ref.ID != st.ref || ref.Object != h.Object || ref.Room != msg.Room ||
		ref.Message != msg.ID || ref.Seq != msg.Seq || ref.Version != 1 ||
		!ref.Expires.Equal(msg.Expires) || ref.Revoked || len(ref.Hidden) != 0 {
		return c.Stale
	}
	charge := quota.Charge{
		Owner: a.Key(), Ref: st.ref, Object: h.Object, Kind: h.Kind,
		Bytes: h.Bytes, Sent: a.At, Saved: st.roomKind == c.Saved,
	}
	if !b.active() {
		return c.Unavailable
	}
	p, err := b.f.locked(b.call, b.tx, a, &st.policy)
	if !b.active() {
		return c.Unavailable
	}
	if err != nil {
		return err
	}
	ledger := quota.Ledger{Ctx: b.call, Tx: b.tx, Environment: b.f.environment}
	err = ledger.Publish(a, p, h, charge, v.Book, v.HideForOwner, msg.Room, msg.ID, msg.Seq)
	if !b.active() {
		return c.Unavailable
	}
	if err != nil {
		return err
	}
	err = u.Tx.WriteMedia(v)
	if !b.active() {
		return c.Unavailable
	}
	return err
}
