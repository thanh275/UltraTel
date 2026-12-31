package m3flow

import (
	"context"
	"database/sql"
	"math"

	c "ultratel.local/chat/internal/chatcore"
	flow "ultratel.local/chat/internal/chatflow"
	m "ultratel.local/chat/internal/messages"
	sy "ultratel.local/chat/internal/sync"
)

// SendHost uses the supplied transaction. PrepareSend locks the current room,
// policy and directory and reserves the allocation and event. CheckSend must
// revalidate group rights, peer policy, content class and refs under lock.
type SendHost interface {
	PrepareSend(c.Actor, flow.Request) (flow.State, error)
	CheckSend(c.Actor, flow.Request, m.Message) error
}

// SendUnit handles one sendMessage through Guarded and chatflow.Send.
type SendUnit struct {
	rows          m.MessageRows
	drafts        sy.DraftRows
	host          SendHost
	actor         c.Actor
	request       flow.Request
	allocation    m.Allocation
	draftRevision uint64
	started       bool
	ready         bool
}

func NewSendUnit(ctx context.Context, tx *sql.Tx, host SendHost) (*SendUnit, error) {
	if ctx == nil || ctx.Err() != nil || tx == nil || host == nil {
		return nil, c.Unavailable
	}
	return &SendUnit{
		rows:   m.MessageRows{Ctx: ctx, Tx: tx},
		drafts: sy.DraftRows{Ctx: ctx, Tx: tx},
		host:   host,
	}, nil
}

func (u *SendUnit) ResolveSend(a c.Actor, in flow.Request) (flow.State, error) {
	no := flow.State{}
	if u == nil || u.host == nil || u.rows.Ctx == nil || u.rows.Tx == nil || u.rows.Ctx.Err() != nil {
		return no, c.Unavailable
	}
	if u.started {
		return no, c.Stale
	}
	u.started = true
	if a.Authorize() != nil {
		return no, c.Denied
	}
	if in.Room == "" || in.Input.ClientID == "" || in.CopyRoom != "" || in.CopyID != "" || in.CopyVersion != 0 || in.ShowAuthor {
		return no, c.Invalid
	}
	st, err := u.host.PrepareSend(a, in)
	if err != nil {
		return no, messageHostError(err)
	}
	alloc := st.Allocation
	if st.Room.ID != in.Room || st.Room.Version != in.Input.RoomVersion || st.Policy.Room != in.Room ||
		alloc.Policy != st.Policy.Version || alloc.ID == "" || st.EventID == "" ||
		alloc.Seq == 0 || alloc.Seq > math.MaxInt64 || alloc.Seq <= st.Policy.EffectiveAfter {
		return no, c.Stale
	}
	if st.Room.Check(a) != nil || !st.Room.CanSee(a.Key(), alloc.Seq) {
		return no, c.Denied
	}
	st.Original = nil
	st.Draft = sy.Draft{}
	if q := in.Input.Quote; q != (m.Quote{}) {
		if q.Source == "" || q.Version == 0 {
			return no, c.Invalid
		}
		original, err := u.rows.Load(in.Room, q.Source)
		if err != nil {
			return no, err
		}
		if original.ID != q.Source || original.Version != q.Version || original.Seq >= alloc.Seq || !original.Live(a, st.Room) {
			return no, c.Denied
		}
		st.Original = &original
	}
	if in.DraftVersion != 0 {
		st.Draft, err = u.drafts.Draft(a, in.Room)
		if err != nil {
			return no, err
		}
	}
	if u.rows.Ctx.Err() != nil {
		return no, c.Unavailable
	}
	u.actor = a
	u.request = in
	u.allocation = alloc
	u.draftRevision = st.Draft.Revision
	u.ready = true
	return st, nil
}

func (u *SendUnit) StoreSend(msg m.Message, next *sy.Draft) error {
	if u == nil || u.host == nil || u.rows.Ctx == nil || u.rows.Tx == nil || u.rows.Ctx.Err() != nil {
		return c.Unavailable
	}
	if !u.ready {
		return c.Stale
	}
	u.ready = false
	a, in, alloc := u.actor, u.request, u.allocation
	if a.Authorize() != nil || msg.Author != a.Key() {
		return c.Denied
	}
	if msg.Room != in.Room || msg.ID != alloc.ID || msg.ClientID != in.Input.ClientID ||
		msg.Seq != alloc.Seq || msg.Version != 1 || msg.Policy != alloc.Policy || !msg.Sent.Equal(a.At) {
		return c.Stale
	}
	clear := in.DraftVersion != 0 && in.DraftVersion == u.draftRevision
	if clear != (next != nil) {
		return c.Stale
	}
	var draft sy.Draft
	if next != nil {
		draft = *next
		if draft.Owner != a.Key() || draft.Room != in.Room || draft.Text != (c.Sealed{}) {
			return c.Denied
		}
		if u.draftRevision >= math.MaxInt64 || draft.Revision != u.draftRevision+1 {
			return c.Stale
		}
	}
	if err := u.host.CheckSend(a, in, msg); err != nil {
		return messageHostError(err)
	}
	if err := u.rows.Store(0, msg); err != nil {
		return err
	}
	if clear {
		return u.drafts.WriteDraft(a, draft)
	}
	return nil
}
