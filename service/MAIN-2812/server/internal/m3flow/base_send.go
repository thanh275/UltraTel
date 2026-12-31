package m3flow

import (
	"reflect"

	c "ultratel.local/chat/internal/chatcore"
	flow "ultratel.local/chat/internal/chatflow"
	m "ultratel.local/chat/internal/messages"
)

// The caller owns SQLAtom and has already checked Previous. Never increment
// the head, allocate an event or consume an envelope on a replay or read.
func (b *baseTx) PrepareSend(a c.Actor, in flow.Request) (flow.State, error) {
	var none flow.State
	if err := b.begin(a, "send"); err != nil {
		return none, err
	}
	st, err := b.send(a, in)
	if err != nil {
		return none, err
	}
	x := st.content
	cap := st.boundary.Limits.TTL["message"]
	seq, err := b.service.rooms.ReserveSequence(b.ctx, b.tx, x.Room.ID, x.Room.Version)
	if err != nil {
		return none, err
	}
	if seq != x.Through+1 || seq > roomLimit {
		return none, c.Stale
	}
	expiry, err := x.Policy.Expiry(x.Room.ID, seq, a.At, cap)
	if err != nil {
		return none, err
	}
	id, err := c.NewEventID()
	if err != nil {
		return none, err
	}
	event, err := c.NewEventID()
	if err != nil {
		return none, err
	}
	if event == id {
		return none, c.Stale
	}
	alloc := m.Allocation{ID: id, Seq: seq, Policy: x.Policy.Version, Expires: expiry}
	if _, err = m.ApplyMessage(a, x.Directory, x.Room, in.Input, alloc, st.original); err != nil {
		return none, err
	}
	if err = b.terminal(expiry, st.until, st.proof.Until); err != nil {
		return none, err
	}
	b.request, b.allocation, b.policy, b.head, b.event = in, alloc, x.Policy, x.Through, event
	b.class, b.cap, b.limitVersion = st.proof.Class, cap, st.boundary.Limits.Revision
	return flow.State{Directory: x.Directory, Room: x.Room, Policy: x.Policy, Cap: cap, Allocation: alloc, EventID: event}, nil
}

// Reconstruct independently from locked evidence and the original accepted
// timestamp. SendUnit is the sole writer of MessageRows and the draft CAS.
func (b *baseTx) CheckSend(a c.Actor, in flow.Request, msg m.Message) error {
	if err := b.take(a, "send"); err != nil {
		return err
	}
	if !b.checkedBoundary || b.event == "" || b.request != in || b.allocation.Seq == 0 {
		return c.Stale
	}
	st, err := b.send(a, in)
	if err != nil {
		return err
	}
	x := st.content
	expiry, err := x.Policy.Expiry(in.Room, b.allocation.Seq, a.At, st.boundary.Limits.TTL["message"])
	if err != nil {
		return err
	}
	if !expiry.Equal(b.allocation.Expires) {
		return c.Stale
	}
	want, err := m.ApplyMessage(b.actor, x.Directory, x.Room, in.Input, b.allocation, st.original)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(want, msg) {
		return c.Denied
	}
	return b.spend(b.actor, st.proof, want, b.event, st.until)
}
