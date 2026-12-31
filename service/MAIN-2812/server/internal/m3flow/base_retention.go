package m3flow

import (
	c "ultratel.local/chat/internal/chatcore"
	p "ultratel.local/chat/internal/profile"
	q "ultratel.local/chat/internal/quota"
	r "ultratel.local/chat/internal/retention"
)

func (b *baseTx) limits(a c.Actor) (q.Policy, r.Period, error) {
	policy, err := b.service.rooms.limits(b.ctx, b.tx, a.Key())
	if err != nil {
		return q.Policy{}, r.Period{}, err
	}
	cap, ok := policy.TTL["message"]
	if _, err = cap.End(a.At); err != nil || !ok {
		return q.Policy{}, r.Period{}, c.Unavailable
	}
	return policy, cap, nil
}

func baseTimer(a c.Actor, x RoomContent) bool {
	if x.Room.Check(a) != nil || x.Through >= roomLimit {
		return false
	}
	switch x.Room.Kind {
	case c.Group:
		return x.Group.Can(a.Key(), "timer", c.Key{}, a.At)
	case c.Direct:
		peer, ok := x.Room.Peer(a.Key())
		return ok && !x.Directory.Blocked(a.Key(), peer) && (x.Route == nil || !x.Route.Frozen)
	case c.Saved:
		return true
	}
	return false
}

func (b *baseTx) ResolveRetention(a c.Actor, id string) (p.Directory, c.Room, r.Policy, uint64, r.Period, string, error) {
	fail := func(err error) (p.Directory, c.Room, r.Policy, uint64, r.Period, string, error) {
		return p.Directory{}, c.Room{}, r.Policy{}, 0, r.Period{}, "", err
	}
	if err := b.begin(a, "retention"); err != nil {
		return fail(err)
	}
	x, err := b.content(a, id, "timer")
	if err != nil {
		return fail(err)
	}
	if !baseTimer(a, x) {
		return fail(c.Denied)
	}
	if x.Policy.Version >= roomLimit {
		return fail(c.Stale)
	}
	policy, cap, err := b.limits(a)
	if err != nil {
		return fail(err)
	}
	event, err := c.NewEventID()
	if err != nil {
		return fail(err)
	}
	if err = b.terminal(); err != nil {
		return fail(err)
	}
	b.policy, b.head, b.roomVersion, b.limitVersion, b.cap = x.Policy, x.Through, x.Room.Version, policy.Revision, cap
	return x.Directory, x.Room, x.Policy, x.Through, cap, event, nil
}

// Membership and retention have independent revisions. Fence both and the
// current head. Earlier messages retain their policy and absolute expiry.
func (b *baseTx) StoreRetention(next r.Policy, expected uint64) error {
	if b == nil {
		return c.Unavailable
	}
	a := b.actor
	if err := b.take(a, "retention"); err != nil {
		return err
	}
	if expected == 0 || expected != b.policy.Version || next.Room != b.policy.Room || next.Version > roomLimit {
		return c.Stale
	}
	x, err := b.content(a, next.Room, "timer")
	if err != nil {
		return err
	}
	if x.Policy != b.policy || x.Through != b.head || x.Room.Version != b.roomVersion {
		return c.Stale
	}
	policy, cap, err := b.limits(a)
	if err != nil {
		return err
	}
	if policy.Revision != b.limitVersion || cap != b.cap {
		return c.Stale
	}
	check := func(actor c.Actor) error {
		if !baseTimer(actor, x) {
			return c.Denied
		}
		want, e := r.SetPolicy(actor, x.Room, x.Policy, expected, x.Through, next.Value, cap)
		if e != nil {
			return e
		}
		if want != next {
			return c.Stale
		}
		return nil
	}
	if err = check(a); err != nil {
		return err
	}
	// A delayed policy change cannot backdate its effective sequence when
	// an imported room has an inconsistent high water mark.
	const update = `UPDATE authority.room SET policy_version=$6,policy_unit=$7,policy_amount=$8,effective_after=$4
 WHERE environment=$1 AND room_id=$2 AND revision=$3 AND head=$4 AND policy_version=$5
 AND policy_unit=$9 AND policy_amount=$10 AND effective_after=$11
 AND NOT EXISTS(SELECT FROM m2.message_rows WHERE room=$2 AND seq>$4)`
	if err = roomExec(b.ctx, b.tx, update, b.service.rooms.Environment, next.Room, x.Room.Version, b.head, expected, next.Version, next.Value.Unit, next.Value.Amount,
		b.policy.Value.Unit, b.policy.Value.Amount, b.policy.EffectiveAfter); err != nil {
		return err
	}
	fresh, err := b.fresh(a)
	if err != nil {
		return err
	}
	return check(fresh)
}
