package m3flow

import (
	"context"
	"database/sql"
	"reflect"
	"slices"
	"sort"

	c "ultratel.local/chat/internal/chatcore"
	g "ultratel.local/chat/internal/groups"
	p "ultratel.local/chat/internal/profile"
)

// GroupRows owns no session state. Open creates one lease for one SQLAtom.
type GroupRows struct {
	Rooms        RoomRows
	CreateID     func(c.Key, string) (string, error)
	PrepareEpoch PrepareEpoch
}

// StageValue uses the identical server-side group ID and command digest
// as commitGroup. Call only from the independently verified material issuer
// after inserting its scoped reference lease in the same transaction.
func (v GroupRows) StageValue(ctx context.Context, tx *sql.Tx, a c.Actor, key string, in GroupInput, x GroupMaterial) error {
	if !validSession(a) || !privateHeaderValid(key, 512) || !v.Rooms.Configured() {
		return c.Denied
	}
	if in.Operation == "createGroup" {
		if v.CreateID == nil {
			return c.Unavailable
		}
		id, err := v.CreateID(a.Key(), key)
		if err != nil || in.Group != "" && in.Group != id {
			return c.Stale
		}
		in.Group = id
	}
	if err := validateGroupWrite(in); err != nil {
		return err
	}
	current, err := v.Rooms.refresh(ctx, tx, a)
	if err != nil {
		return err
	}
	cmd, err := bindGroupInput(current.Ticket, key, in)
	if err != nil {
		return err
	}
	return v.Rooms.StageGroupMaterial(ctx, tx, current, cmd, in, x)
}

func (v GroupRows) Ports() (GroupPorts, error) {
	if !v.Rooms.Configured() || v.CreateID == nil || v.PrepareEpoch == nil {
		return GroupPorts{}, c.Unavailable
	}
	return GroupPorts{CreateID: v.CreateID, Open: func(ctx context.Context, tx *sql.Tx) (GroupDomain, error) {
		if nilObjectDependency(ctx) || ctx.Err() != nil || tx == nil {
			return nil, c.Unavailable
		}
		return &groupWrite{v: v, ctx: ctx, tx: tx}, nil
	}}, nil
}

type groupWrite struct {
	v           GroupRows
	ctx         context.Context
	tx          *sql.Tx
	used, ready bool
	actor       c.Actor
	cmd         c.Command
	in          GroupInput
	old         roomState
	target      c.Key
	seq         uint64
	event, link string
	material    GroupMaterial
}

var _ GroupDomain = (*groupWrite)(nil)

func (t *groupWrite) PriorStatus(receipt c.Receipt) (string, error) {
	if t == nil || t.used || receipt.Command.Kind != "joinGroup" || receipt.Command.Resource != receipt.Subject || receipt.At.IsZero() {
		return "", c.Stale
	}
	t.used = true
	x, err := t.v.Rooms.action(t.ctx, t.tx, receipt.Subject, receipt.Seq)
	if err != nil {
		return "", err
	}
	if x.Command != receipt.Command || x.EventID != receipt.EventID || x.Revision != receipt.Revision || !validGroupJoinStatus(x.Status) {
		return "", c.Stale
	}
	return x.Status, nil
}

func (t *groupWrite) lockOld() (roomState, error) {
	v, ctx, tx, id := t.v.Rooms, t.ctx, t.tx, t.cmd.Resource
	if t.in.Operation == "createGroup" {
		derived, err := t.v.CreateID(t.cmd.Actor, t.cmd.ID)
		if err != nil || derived != id || !privateRouteID.MatchString(derived) {
			return roomState{}, c.Denied
		}
		if err = v.authorize(ctx, tx, t.cmd.Actor, ""); err != nil {
			return roomState{}, err
		}
		var exists bool
		if tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM d1.groups WHERE id=$2) OR
 EXISTS(SELECT FROM authority.room WHERE environment=$1 AND room_id=$2)`, v.Environment, id).Scan(&exists) != nil {
			return roomState{}, c.Unavailable
		}
		if exists {
			return roomState{}, c.Stale
		}
		return roomState{room: c.Room{ID: id, Kind: c.Group}, group: groupState{value: g.Group{ID: id}}}, nil
	}
	if err := v.authorize(ctx, tx, t.cmd.Actor, id); err != nil {
		return roomState{}, err
	}
	old, err := v.lock(ctx, tx, id)
	if err != nil {
		return roomState{}, err
	}
	if old.room.Kind != c.Group || old.room.Version != t.in.Version || old.group.value.Closed {
		return roomState{}, c.Stale
	}
	if t.in.Operation == "groupAction" && old.room.Check(t.actor) != nil {
		return roomState{}, c.Denied
	}
	return old, nil
}

func (t *groupWrite) Prepare(a c.Actor, cmd c.Command, in GroupInput) (g.Group, p.Directory, c.Key, uint64, string, string, error) {
	fail := func(err error) (g.Group, p.Directory, c.Key, uint64, string, string, error) {
		return g.Group{}, p.Directory{}, c.Key{}, 0, "", "", err
	}
	if t == nil || t.used || !validSession(a) || !privateHeaderValid(cmd.ID, 512) || validateGroupWrite(in) != nil {
		return fail(c.Denied)
	}
	t.used = true
	expected, err := bindGroupInput(a.Ticket, cmd.ID, in)
	if err != nil || cmd != expected {
		return fail(c.Stale)
	}
	t.actor, t.cmd, t.in = a, cmd, in
	v, ctx, tx := t.v.Rooms, t.ctx, t.tx
	old, err := t.lockOld()
	if err != nil {
		return fail(err)
	}
	if _, err = v.refresh(ctx, tx, a); err != nil {
		return fail(err)
	}
	directory, target, err := v.groupPeople(ctx, tx, a, old.group.value, in)
	if err != nil {
		return fail(err)
	}
	material, err := v.material(ctx, tx, a, cmd, in, false)
	if err != nil {
		return fail(err)
	}
	seq, err := old.nextSeq(ctx, tx)
	if err != nil || seq <= old.group.value.Last {
		return fail(c.Stale)
	}
	event, err := c.NewEventID()
	if err != nil {
		return fail(err)
	}
	var link string
	if in.Operation == "createGroup" || in.Action == "rotate" {
		link, err = c.NewEventID()
		if err != nil || link == event || link == old.group.value.Link {
			return fail(c.Unavailable)
		}
	}
	if ctx.Err() != nil {
		return fail(c.Unavailable)
	}
	t.old, t.target, t.seq, t.event, t.link, t.material, t.ready = old, target, seq, event, link, material, true
	return old.group.value, directory, target, seq, event, link, nil
}

// Check the exact core transition against a second locked read. The order
// of disband revocations varies with map traversal, so compare sorted copies.
func groupEquivalent(actual, want g.Result) bool {
	order := func(keys []c.Key) []c.Key {
		out := slices.Clone(keys)
		sort.Slice(out, func(i, j int) bool { return roomKeyLess(out[i], out[j]) })
		return out
	}
	actual.Revoke = order(actual.Revoke)
	want.Revoke = order(want.Revoke)
	return reflect.DeepEqual(actual, want)
}

func (t *groupWrite) verify(result g.Result) (g.Result, c.Actor, error) {
	var none g.Result
	fail := func(err error) (g.Result, c.Actor, error) { return none, c.Actor{}, err }
	old, err := t.lockOld()
	if err != nil {
		return fail(err)
	}
	if !reflect.DeepEqual(old, t.old) {
		return fail(c.Stale)
	}
	v, ctx, tx := t.v.Rooms, t.ctx, t.tx
	fresh, err := v.refresh(ctx, tx, t.actor)
	if err != nil {
		return fail(err)
	}
	prior := old.group.value
	d, target, err := v.groupPeople(ctx, tx, fresh, prior, t.in)
	if err != nil || target != t.target {
		return fail(c.Denied)
	}
	command, err := bindGroupCommand(t.in, prior, target, t.link)
	if err != nil {
		return fail(err)
	}
	var expected g.Result
	switch t.cmd.Kind {
	case "createGroup":
		expected, err = g.Create(t.actor, t.cmd.Resource, command.Value, command.Link, t.seq)
	case "joinGroup":
		expected, err = g.Join(fresh, d, prior, command, t.seq)
	case "groupAction":
		if !prior.Can(fresh.Key(), command.Action, target, fresh.At) {
			return fail(c.Denied)
		}
		// Preserve SQLAtom's original microsecond timestamp for duration math.
		expected, err = g.MutateMembership(t.actor, prior, command, t.seq)
	default:
		return fail(c.Invalid)
	}
	if err != nil {
		return fail(err)
	}
	if !groupEquivalent(result, expected) {
		return fail(c.Stale)
	}
	material, err := v.material(ctx, tx, fresh, t.cmd, t.in, true)
	if err != nil || material != t.material {
		return fail(c.Denied)
	}
	return expected, fresh, nil
}

func (t *groupWrite) Save(cmd c.Command, result g.Result) error {
	if t == nil || !t.ready || cmd != t.cmd {
		return c.Stale
	}
	t.ready = false
	expected, fresh, err := t.verify(result)
	if err != nil {
		return err
	}
	if err = t.commit(fresh, expected); err != nil {
		return err
	}
	current, err := t.v.Rooms.refresh(t.ctx, t.tx, fresh)
	if err != nil {
		return err
	}
	if ref, purpose := groupValue(t.in); ref != "" {
		scope, err := readScopeHash(current.Ticket)
		if err != nil {
			return err
		}
		var live bool
		const q = `SELECT revoked AND until_at>clock_timestamp() FROM m2.reference_leases
 WHERE ref=$1 AND purpose=$2 AND room=$3 AND owner_id=$4 AND generation=$5 AND scope_hash=$6 FOR UPDATE`
		if t.tx.QueryRowContext(t.ctx, q, ref, purpose, cmd.Resource, cmd.Actor.ID, cmd.Actor.Generation, scope).Scan(&live) != nil || !live || t.ctx.Err() != nil {
			return c.Denied
		}
	}
	return nil
}
