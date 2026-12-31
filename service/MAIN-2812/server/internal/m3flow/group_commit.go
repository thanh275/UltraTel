package m3flow

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"maps"
	"math"
	"sort"

	c "ultratel.local/chat/internal/chatcore"
	g "ultratel.local/chat/internal/groups"
	r "ultratel.local/chat/internal/retention"
)

func (t *groupWrite) metadata(s roomState) error {
	old, next := t.old.group, s.group
	group := next.value
	if old.value.Version == 0 {
		return roomExec(t.ctx, t.tx, `INSERT INTO d1.groups(id,version,label,owner_id,members,created,status) VALUES($1,1,$2,$3,$4,$5,'active')`,
			group.ID, next.label, groupOwner(group).ID, len(group.Members), t.actor.At)
	}
	if old.metadata == 0 || old.metadata >= math.MaxInt64 {
		return c.Stale
	}
	args := []any{group.ID, old.metadata, groupOwner(old.value).ID, len(old.value.Members), old.label}
	const match = ` WHERE id=$1 AND version=$2 AND owner_id=$3 AND members=$4 AND label=$5 AND status='active'`
	if group.Closed {
		// D1 has only active/locked rows with positive membership. The durable
		// terminal authority.room row reserves the ID permanently.
		return roomExec(t.ctx, t.tx, `DELETE FROM d1.groups`+match, args...)
	}
	return roomExec(t.ctx, t.tx, `UPDATE d1.groups SET version=version+1,owner_id=$6,members=$7,label=$8`+match,
		append(args, groupOwner(group).ID, len(group.Members), next.label)...)
}

func (t *groupWrite) nextState(result g.Result) (roomState, error) {
	old := t.old
	next := result.Next
	s := roomState{room: c.Room{ID: next.ID, Kind: c.Group, Version: next.Version}, head: t.seq, policy: old.policy}
	if old.room.Version == 0 {
		s.policy = r.Policy{Room: next.ID, Version: 1, Value: r.Period{Unit: "off"}}
	}
	if old.room.Version != 0 && next.Epoch != old.group.value.Epoch && (!result.Rotate || next.Epoch != old.group.value.Epoch+1) {
		return roomState{}, c.Stale
	}
	if result.Status == "joined" {
		// A history-enabled rejoin must retain the most restrictive floor.
		// A new account generation must never inherit a prior owner's
		// personal tombstone. Read both kinds while the room is locked.
		if len(result.Events) != 1 || result.Events[0].Kind != "joined" ||
			result.Events[0].GroupID != next.ID || result.Events[0].Seq != t.seq || next.Last != t.seq ||
			next.ID != old.room.ID || old.room.Version == 0 || next.Version != old.room.Version+1 || t.seq <= old.head || t.seq > roomLimit ||
			len(next.Members) != len(old.group.value.Members)+1 {
			return roomState{}, c.Stale
		}
		k := result.Events[0].Subject
		member, ok := next.Members[k]
		_, already := old.group.value.Members[k]
		if !ok || already || !k.Valid() || member.Joined != t.seq {
			return roomState{}, c.Stale
		}
		// Validate both dimensions independently for *every* prior clear.
		// A small sequence cannot conceal a future room revision.
		var public, personal uint64
		var bounded bool
		const floors = `SELECT COALESCE(max(through) FILTER(WHERE shared),0),
 COALESCE(max(through) FILTER(WHERE NOT shared),0),
 COALESCE(bool_and(revision BETWEEN 1 AND $5 AND through BETWEEN 0 AND $6),true)
 FROM (
 SELECT revision,through,true AS shared FROM authority.group_clear
 WHERE environment=$1 AND room_id=$2
 UNION ALL
 SELECT revision,through,false AS shared FROM authority.room_clear
 WHERE environment=$1 AND room_id=$2 AND visibility='self' AND owner_id=$3 AND generation=$4
 ) AS history`
		if t.tx.QueryRowContext(t.ctx, floors, t.v.Rooms.Environment, next.ID, k.ID, k.Generation, old.room.Version, old.head).Scan(&public, &personal, &bounded) != nil ||
			!bounded || public > old.head || personal > old.head || t.ctx.Err() != nil {
			return roomState{}, c.Stale
		}
		if public > member.Cleared {
			member.Cleared = public
		}
		if personal > member.Cleared {
			member.Cleared = personal
		}
		next.Members = maps.Clone(next.Members)
		next.Members[k] = member
	}
	s.group = groupState{value: next, label: old.group.label, packages: old.group.packages}
	if t.material.Label != "" {
		s.group.label = t.material.Label
	}
	if next.Closed {
		s.group.label = ""
		s.group.packages = nil
		return s, nil
	}
	if old.room.Version == 0 || result.Rotate {
		keys := orderedRoomKeys(next.Members)
		packages, err := t.v.PrepareEpoch(t.ctx, t.tx, next.ID, next.Epoch, keys)
		if err != nil || len(packages) != len(next.Members) || t.ctx.Err() != nil {
			return roomState{}, c.Unavailable
		}
		s.group.packages = make([]EpochPackage, len(packages))
		prior := map[string]bool{}
		for _, p := range old.group.packages {
			prior[string(p.Wrapped)] = true
		}
		for i, p := range packages {
			if prior[string(p.Wrapped)] {
				return roomState{}, c.Stale
			}
			p.Wrapped = bytes.Clone(p.Wrapped)
			s.group.packages[i] = p
		}
		sort.Slice(s.group.packages, func(i, j int) bool { return roomKeyLess(s.group.packages[i].Recipient, s.group.packages[j].Recipient) })
		if !validGroupPackages(next, s.group.packages) {
			return roomState{}, c.Stale
		}
	}
	return s, nil
}

func invalidateRoom(ctx context.Context, tx *sql.Tx, env, room string, control, prior uint64) error {
	if prior == 0 {
		return nil
	}
	// Keep permanent denials and explicit revocations. A superseded usable
	// grant is removed, allowing a fresh, separately authorized room grant.
	steps := []struct {
		query string
		args  []any
	}{
		{`UPDATE authority.lease SET revoked_at=$3 WHERE environment=$1 AND room_id=$2 AND revoked_at IS NULL`, []any{env, room, control}},
		{`DELETE FROM m2.object_leases WHERE room=$1 AND room_rev<=$2`, []any{room, prior}},
		{`DELETE FROM m2.object_grants WHERE room=$1 AND room_version<=$2 AND NOT revoked`, []any{room, prior}},
		{`UPDATE m2.reference_leases SET revoked=true WHERE room=$1 AND NOT revoked
 AND purpose IN ('message','copy_message','quote','group_rename','group_avatar','group_description','group_timer','group_pin')`, []any{room}},
	}
	for _, step := range steps {
		if _, err := tx.ExecContext(ctx, step.query, step.args...); err != nil || ctx.Err() != nil {
			return c.Unavailable
		}
	}
	var clean bool
	if tx.QueryRowContext(ctx, `SELECT NOT EXISTS(SELECT FROM authority.lease WHERE environment=$1 AND room_id=$2 AND revoked_at IS NULL)
 AND NOT EXISTS(SELECT FROM m2.object_leases WHERE room=$2)
 AND NOT EXISTS(SELECT FROM m2.object_grants WHERE room=$2 AND NOT revoked)`, env, room).Scan(&clean) != nil || !clean {
		return c.Stale
	}
	return nil
}

func dropRoomDrafts(ctx context.Context, tx *sql.Tx, room string, viewer c.Key) error {
	if room == "" || viewer != (c.Key{}) && !roomKeyValid(viewer) {
		return c.Invalid
	}
	const match = ` WHERE room=$1 AND ($2::boolean OR (owner_id=$3 AND generation=$4))`
	for _, q := range []string{
		`UPDATE m2.reference_leases SET revoked=true` + match + ` AND purpose='draft_text' AND NOT revoked`,
		`UPDATE m2.drafts SET revision=revision+1,text_ref='',ref_version=0` + match + ` AND (text_ref<>'' OR ref_version<>0)`,
	} {
		if _, err := tx.ExecContext(ctx, q, room, viewer == (c.Key{}), viewer.ID, viewer.Generation); err != nil || ctx.Err() != nil {
			return c.Unavailable
		}
	}
	return nil
}

func (t *groupWrite) clearAll(a c.Actor, s roomState) error {
	v, ctx, tx := t.v.Rooms, t.ctx, t.tx
	room := t.old.group.value.Room("text", a.At)
	_, clean, err := r.ClearHistory(a, room, t.old.room.Version, t.seq, "all", false)
	if err != nil || clean.Marker.Revision != s.room.Version || clean.Marker.Through != t.seq {
		return c.Denied
	}
	work, err := json.Marshal(clean.Invalidate)
	if err != nil {
		return c.Unavailable
	}
	if err = roomExec(ctx, tx, `INSERT INTO authority.group_clear(environment,room_id,revision,through,work) VALUES($1,$2,$3,$4,$5::jsonb)`,
		v.Environment, room.ID, s.room.Version, t.seq, string(work)); err != nil {
		return err
	}
	if err = releaseCharges(ctx, tx, v.Environment, &a, clean); err != nil {
		return err
	}
	return dropRoomDrafts(ctx, tx, room.ID, c.Key{})
}

func (t *groupWrite) commit(a c.Actor, result g.Result) error {
	v, ctx, tx := t.v.Rooms, t.ctx, t.tx
	revision, err := v.control(ctx, tx)
	if err != nil {
		return err
	}
	s, err := t.nextState(result)
	if err != nil {
		return err
	}
	if t.in.Action == "timer" {
		policy, err := t.v.Rooms.groupPolicy(t.ctx, t.tx, a, t.old, t.seq, t.material)
		if err != nil {
			return err
		}
		s.policy = policy
	}
	if t.in.Action == "pin" {
		if err = v.pin(ctx, tx, a, t.old, t.material); err != nil {
			return err
		}
	}
	if err = t.metadata(s); err != nil {
		return err
	}
	if err = v.save(ctx, tx, t.old, s); err != nil {
		return err
	}
	if !result.Next.Closed {
		check, err := v.lock(ctx, tx, s.room.ID)
		if err != nil {
			return err
		}
		actual, err := groupBytes(check)
		defer clear(actual)
		if err != nil {
			return err
		}
		expected, err := groupBytes(s)
		defer clear(expected)
		if err != nil || !bytes.Equal(actual, expected) || check.policy != s.policy || check.head != t.seq || check.group.metadata != t.old.group.metadata+1 {
			return c.Stale
		}
	}
	x := groupActionRecord{Command: t.cmd, EventID: t.event, Status: result.Status, Seq: t.seq, Revision: s.room.Version, Events: result.Events}
	if err = v.writeAction(ctx, tx, x); err != nil {
		return err
	}
	if t.in.Action == "clear" || result.Next.Closed {
		if err = t.clearAll(a, s); err != nil {
			return err
		}
	} else {
		// Losing the right to send text need not change room membership.
		// Use the canonical permissions at this same immutable actor time
		// for demotions, mutes, role restrictions and disabled text.
		lost := make(map[c.Key]bool)
		for _, k := range result.Revoke {
			lost[k] = true
		}
		for k := range t.old.group.value.Members {
			if t.old.group.value.Can(k, "text", c.Key{}, a.At) && !result.Next.Can(k, "text", c.Key{}, a.At) {
				lost[k] = true
			}
		}
		ordered := make([]c.Key, 0, len(lost))
		for k := range lost {
			ordered = append(ordered, k)
		}
		sort.Slice(ordered, func(i, j int) bool { return roomKeyLess(ordered[i], ordered[j]) })
		for _, k := range ordered {
			if err = dropRoomDrafts(ctx, tx, s.room.ID, k); err != nil {
				return err
			}
		}
	}
	return invalidateRoom(ctx, tx, v.Environment, s.room.ID, revision, t.old.room.Version)
}
