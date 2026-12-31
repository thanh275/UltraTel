package m3flow

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"

	c "ultratel.local/chat/internal/chatcore"
	g "ultratel.local/chat/internal/groups"
	p "ultratel.local/chat/internal/profile"
)

// An account selector has no generation supplied by the requester. Search
// only the relevant locked roster. Ambiguous generations must be rejected.
func groupTarget[T any](set map[c.Key]T, selector string) (c.Key, error) {
	var hit c.Key
	for key := range set {
		if key.ID != selector {
			continue
		}
		if hit.Valid() || !roomKeyValid(key) {
			return c.Key{}, c.Denied
		}
		hit = key
	}
	if !hit.Valid() {
		return c.Key{}, c.Denied
	}
	return hit, nil
}

func (v RoomRows) groupPeople(ctx context.Context, tx *sql.Tx, a c.Actor, old g.Group, in GroupInput) (p.Directory, c.Key, error) {
	fail := func(err error) (p.Directory, c.Key, error) { return p.Directory{}, c.Key{}, err }
	actor, live, err := v.Directory.Current(ctx, tx, a.Key())
	if err != nil || !live {
		return fail(c.Denied)
	}
	keys := map[c.Key]bool{a.Key(): true}
	for k := range old.Members {
		keys[k] = true
	}
	var target c.Key
	if in.Target != "" {
		switch in.Channel {
		case "approve", "reject":
			target, err = groupTarget(old.Pending, in.Target)
			if err == nil {
				keys[old.Pending[target].Issuer] = true
			}
		case "contact":
			target, err = groupTarget(actor.Contacts, in.Target)
			if !actor.Contacts[target] {
				return fail(c.Denied)
			}
		case "username", "phone":
			target, err = v.Directory.ResolveExact(ctx, tx, in.Channel, in.Target)
		case "":
			if in.Operation != "groupAction" {
				return fail(c.Invalid)
			}
			if in.Action == "unban" {
				target, err = groupTarget(old.Banned, in.Target)
			} else {
				target, err = groupTarget(old.Members, in.Target)
			}
		default:
			return fail(c.Invalid)
		}
		if err != nil || !target.Valid() {
			return fail(c.Denied)
		}
		keys[target] = true
	}
	d, err := v.liveDirectory(ctx, tx, keys)
	if err != nil {
		return fail(err)
	}
	if !d.Live(a.Key()) {
		return fail(c.Denied)
	}
	switch in.Channel {
	case "phone", "username":
		field := p.Phone
		if in.Channel == "username" {
			field = p.Username
		}
		if !d.ResolvePolicy(target, a.Key(), field) {
			return fail(c.Denied)
		}
	case "contact":
		if !d.Live(target) || !d.People[a.Key()].Contacts[target] {
			return fail(c.Denied)
		}
	}
	return d, target, nil
}

type groupActionRecord struct {
	Command         c.Command
	EventID, Status string
	Seq, Revision   uint64
	Events          []g.Event
}

func (v RoomRows) actionAAD(id, event string, seq, version uint64) []byte {
	data, _ := json.Marshal([]any{"authority.group_action.v1", v.Environment, id, event, seq, version})
	return data
}

func (v RoomRows) writeAction(ctx context.Context, tx *sql.Tx, x groupActionRecord) error {
	raw, err := json.Marshal(x)
	if err != nil {
		return c.Stale
	}
	defer clear(raw)
	sealed, err := v.SealGroup(ctx, v.actionAAD(x.Command.Resource, x.EventID, x.Seq, x.Revision), raw)
	if err != nil || len(sealed) == 0 || len(sealed) > (4<<20)+32 || ctx.Err() != nil {
		return c.Unavailable
	}
	return roomExec(ctx, tx, `INSERT INTO authority.group_action(environment,room_id,revision,seq,event_id,sealed) VALUES($1,$2,$3,$4,$5,$6)`,
		v.Environment, x.Command.Resource, x.Revision, x.Seq, x.EventID, sealed)
}

func (v RoomRows) action(ctx context.Context, tx *sql.Tx, id string, seq uint64) (groupActionRecord, error) {
	var none, x groupActionRecord
	if _, err := v.control(ctx, tx); err != nil {
		return none, err
	}
	if !privateRouteID.MatchString(id) || seq == 0 || seq > roomLimit {
		return none, c.Invalid
	}
	var revision uint64
	var event string
	var sealed []byte
	var stored c.Command
	const q = `SELECT h.revision,h.event_id,h.sealed,o.owner_id,o.generation,o.operation_id,o.kind,o.resource,o.binding FROM authority.group_action h
 JOIN m2.operations o ON o.event_id=h.event_id AND o.resource=h.room_id AND o.subject=h.room_id
 AND o.item_seq=h.seq AND o.revision=h.revision
 WHERE h.environment=$1 AND h.room_id=$2 AND h.seq=$3 FOR SHARE OF h,o`
	if tx.QueryRowContext(ctx, q, v.Environment, id, seq).Scan(&revision, &event, &sealed, &stored.Actor.ID, &stored.Actor.Generation, &stored.ID, &stored.Kind, &stored.Resource, &stored.ContentBinding) != nil ||
		event == "" || revision == 0 || revision > roomLimit || len(sealed) == 0 || len(sealed) > (4<<20)+32 {
		return none, c.Stale
	}
	data, err := v.OpenGroup(ctx, v.actionAAD(id, event, seq, revision), sealed)
	defer clear(data)
	if err != nil || json.Unmarshal(data, &x) != nil || x.Seq != seq || x.Revision != revision || x.EventID != event ||
		x.Command != stored || x.Command.Resource != id || !roomKeyValid(x.Command.Actor) || x.Command.ID == "" || x.Command.ContentBinding == "" || len(x.Events) > 2 {
		return none, c.Stale
	}
	canonical, err := json.Marshal(x)
	defer clear(canonical)
	if err != nil || !bytes.Equal(data, canonical) {
		return none, c.Stale
	}
	for _, e := range x.Events {
		if e.GroupID != id || e.Seq != seq || e.Kind == "" {
			return none, c.Stale
		}
	}
	switch x.Command.Kind {
	case "createGroup":
		if revision != 1 || x.Status != "created" {
			return none, c.Stale
		}
	case "joinGroup":
		if !validGroupJoinStatus(x.Status) {
			return none, c.Stale
		}
	case "group.departed":
		if x.Status != "left" || len(x.Events) == 0 || x.Events[0].Kind != "deleted" || x.Events[0].Subject != stored.Actor {
			return none, c.Stale
		}
	case "groupAction":
		if x.Status != "left" && x.Status != "closed" && x.Status != "changed" {
			return none, c.Stale
		}
	default:
		return none, c.Stale
	}
	if ctx.Err() != nil {
		return none, c.Unavailable
	}
	return x, nil
}

func (v RoomRows) GroupSnapshot(ctx context.Context, tx *sql.Tx, a c.Actor, id string, seq uint64) (p.Directory, g.Group, g.Event, error) {
	fail := func(err error) (p.Directory, g.Group, g.Event, error) {
		return p.Directory{}, g.Group{}, g.Event{}, err
	}
	if err := v.authorize(ctx, tx, a.Key(), id); err != nil {
		return fail(err)
	}
	current, err := v.refresh(ctx, tx, a)
	if err != nil {
		return fail(err)
	}
	s, err := v.lock(ctx, tx, id)
	if err != nil {
		return fail(err)
	}
	group := s.group.value
	if s.room.Kind != c.Group || group.ID != id || group.Banned[a.Key()] != "" {
		return fail(c.Denied)
	}
	keys := map[c.Key]bool{a.Key(): true}
	var event g.Event
	if seq != 0 {
		if s.room.Check(current) != nil || !s.room.CanSee(current.Key(), seq) || seq > group.Last {
			return fail(c.Denied)
		}
		record, err := v.action(ctx, tx, id, seq)
		if err != nil {
			return fail(err)
		}
		if record.Revision > group.Version || len(record.Events) == 0 {
			return fail(c.Stale)
		}
		// Multiple system effects share a command sequence. Keep every event
		// in the ledger. The single-line API projects its first eligible event.
		for _, item := range record.Events {
			switch item.Kind {
			case "created", "joined", "left", "promoted", "avatar", "pin", "timer", "deleted", "transferred":
				event = item
			default:
				continue
			}
			break
		}
		if !roomKeyValid(event.Subject) {
			return fail(c.Denied)
		}
		keys[event.Subject] = true
	}
	d, err := v.liveDirectory(ctx, tx, keys)
	if err != nil || !d.Live(a.Key()) {
		return fail(c.Denied)
	}
	if _, err = v.refresh(ctx, tx, current); err != nil {
		return fail(err)
	}
	return d, group, event, nil
}

// CheckGroupReplay supplements the independently supplied replay policy.
// An old join receipt must never serve as a membership credential.
func (v RoomRows) CheckGroupReplay(ctx context.Context, tx *sql.Tx, a c.Actor, r c.Receipt) error {
	cmd := r.Command
	if !validSession(a) || cmd.Actor != a.Key() || cmd.Resource != r.Subject || !privateRouteID.MatchString(r.Subject) ||
		r.EventID == "" || r.Revision == 0 || r.Seq == 0 || r.At.IsZero() || r.At.After(a.At) {
		return c.Denied
	}
	// Even a terminal receipt must pass current D1 group authorization.
	// A removed or locked D1 row cannot fall back to account-only access.
	if err := v.authorize(ctx, tx, a.Key(), r.Subject); err != nil {
		return err
	}
	x, err := v.action(ctx, tx, cmd.Resource, r.Seq)
	if err != nil || x.Command != cmd || x.EventID != r.EventID || x.Revision != r.Revision {
		return c.Stale
	}
	finish := func() error { _, err := v.refresh(ctx, tx, a); return err }
	if cmd.Kind == "groupAction" && x.Status == "closed" {
		if len(x.Events) != 1 || x.Events[0].Kind != "disbanded" || x.Events[0].Subject != a.Key() {
			return c.Denied
		}
		return finish()
	}
	s, err := v.lock(ctx, tx, r.Subject)
	if err != nil || s.room.Kind != c.Group || s.group.value.ID != r.Subject || s.room.Version < r.Revision ||
		s.group.value.Last < r.Seq || s.group.value.Banned[a.Key()] != "" {
		return c.Denied
	}
	if cmd.Kind == "groupAction" && x.Status == "left" && len(x.Events) != 0 && x.Events[0].Kind == "left" && x.Events[0].Subject == a.Key() {
		return finish()
	}
	if _, member := s.room.Seat(a.Key()); member {
		return finish()
	}
	if cmd.Kind == "joinGroup" && x.Status == "pending" {
		pending, ok := s.group.value.Pending[a.Key()]
		if ok && !pending.Direct && pending.Issuer == a.Key() && pending.Epoch == s.group.value.LinkEpoch && pending.Link == s.group.value.Link {
			return finish()
		}
	}
	return c.Denied
}

func (v RoomRows) GroupInvitation(ctx context.Context, tx *sql.Tx, a c.Actor, id string, version uint64) (string, error) {
	if err := v.authorize(ctx, tx, a.Key(), id); err != nil {
		return "", err
	}
	s, err := v.lock(ctx, tx, id)
	if err != nil {
		return "", err
	}
	fresh, err := v.refresh(ctx, tx, a)
	if err != nil || s.room.Kind != c.Group || s.group.value.ID != id || s.room.Version != version ||
		!s.group.value.Can(fresh.Key(), "invite", c.Key{}, fresh.At) {
		return "", c.Denied
	}
	return s.group.value.Link, nil
}
