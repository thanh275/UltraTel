package m3flow

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"reflect"

	a "ultratel.local/chat/internal/access"
	c "ultratel.local/chat/internal/chatcore"
	ct "ultratel.local/chat/internal/contacts"
	g "ultratel.local/chat/internal/groups"
	p "ultratel.local/chat/internal/profile"
	rr "ultratel.local/chat/internal/restart"
	r "ultratel.local/chat/internal/retention"
)

// BindCutover binds the real restart journal to the same rows as G1 and
// copy. Inventory still owns the complete protected membership index, peer
// projections, key reservation, cutover sequence and backup-ledger fence.
// Neither a client command nor a live-session shortcut can invoke these
// writes. The restart Store compares its own internally computed exact plan.
func (v GroupRows) BindCutover(base rr.CutoverServices) (rr.CutoverServices, error) {
	if !v.Rooms.Configured() || v.PrepareEpoch == nil || base.Inventory == nil || base.WriteProfile == nil ||
		base.WriteRoom != nil || base.WriteGroup != nil || base.StageTomb == nil || base.RetireDomain == nil {
		return rr.CutoverServices{}, c.Unavailable
	}
	inventory, writeProfile := base.Inventory, base.WriteProfile
	base.Inventory = func(ctx context.Context, tx *sql.Tx, pin rr.RecoveryPin, scope a.Scope) (rr.Inventory, error) {
		if _, err := v.Rooms.control(ctx, tx); err != nil {
			return rr.Inventory{}, err
		}
		x, err := inventory(ctx, tx, pin, scope)
		if err != nil {
			return rr.Inventory{}, err
		}
		k := c.Key{ID: scope.Account, Generation: scope.Generation}
		if !scope.Valid() || x.Profile.Key != k || !x.Complete || !x.FreshKeys || x.Seq <= x.Last || x.Seq > roomLimit ||
			len(x.Groups) != x.GroupCount || len(x.Direct) != x.DirectCount || v.Rooms.Directory.ConfirmCurrent(ctx, tx, x.Profile) != nil {
			return rr.Inventory{}, c.Stale
		}
		seen := map[string]bool{}
		for _, direct := range x.Direct {
			id := direct.Room.ID
			s, err := v.Rooms.lock(ctx, tx, id)
			if err != nil || s.head > x.Last || seen[id] || !reflect.DeepEqual(s.room, direct.Room) {
				return rr.Inventory{}, c.Stale
			}
			if peer, ok := s.room.Peer(k); !ok || peer != direct.Peer {
				return rr.Inventory{}, c.Stale
			}
			seen[id] = true
		}
		for _, group := range x.Groups {
			s, err := v.Rooms.lock(ctx, tx, group.ID)
			if err != nil || s.head > x.Last || seen[group.ID] || group.Members[k].Role == "" || !sameStoredGroup(group, s.group.value) {
				return rr.Inventory{}, c.Stale
			}
			seen[group.ID] = true
		}
		return x, nil
	}
	base.WriteProfile = func(ctx context.Context, tx *sql.Tx, old, next p.Person, consent ct.Consent) error {
		if err := writeProfile(ctx, tx, old, next, consent); err != nil {
			return err
		}
		return v.Rooms.Directory.ConfirmCurrent(ctx, tx, next)
	}
	base.WriteRoom = v.writeRetiredRoom
	base.WriteGroup = v.writeRetiredGroup
	return base, nil
}

func sameStoredGroup(left, right g.Group) bool {
	a, err := g.EncodeRecord(left)
	defer clear(a)
	if err != nil {
		return false
	}
	b, err := g.EncodeRecord(right)
	defer clear(b)
	return err == nil && bytes.Equal(a, b)
}

// The restart fence, consumed intent and retirement are staged by A4 before
// any room writes, and the terminal receipt only after all of them succeed.
func (v RoomRows) retiredFence(ctx context.Context, tx *sql.Tx, k c.Key, cut uint64) (string, uint64, error) {
	revision, err := v.control(ctx, tx)
	if err != nil {
		return "", 0, err
	}
	if !roomKeyValid(k) || cut == 0 || cut > roomLimit {
		return "", 0, c.Invalid
	}
	var claim string
	const q = `SELECT f.claim_id FROM authority.restart_fence f
 JOIN authority.restart_intent i ON i.environment=f.environment AND i.claim_id=f.claim_id
 JOIN authority.retired r ON r.environment=f.environment AND r.account_id=f.account_id AND r.generation=f.generation
 JOIN d1.accounts a ON a.id=f.account_id AND a.generation=f.generation
 WHERE f.environment=$1 AND f.account_id=$2 AND f.generation=$3 AND f.cutover=$4
 AND f.ledger_offset>0 AND i.phase='consumed' AND i.consumed_digest IS NOT NULL
 AND a.status='terminated' AND a.devices=0 AND a.epoch=r.account_epoch AND r.policy_revision=$5
 AND NOT EXISTS(SELECT FROM authority.restart_terminal t WHERE t.environment=f.environment AND t.claim_id=f.claim_id)
 AND NOT EXISTS(SELECT FROM authority.device d WHERE d.environment=f.environment AND d.account_id=f.account_id
 AND d.generation=f.generation AND (NOT d.revoked OR d.unlocked OR d.session_digest IS NOT NULL))
 FOR SHARE OF f,i,r,a`
	if tx.QueryRowContext(ctx, q, v.Environment, k.ID, k.Generation, cut, revision).Scan(&claim) != nil || claim == "" || ctx.Err() != nil {
		return "", 0, c.Denied
	}
	return claim, revision, nil
}

func (v GroupRows) writeRetiredRoom(ctx context.Context, tx *sql.Tx, prior rr.Prior, next rr.Route) error {
	oldKey, ok := prior.Room.Peer(prior.Peer)
	if !ok || prior.Peer != next.Peer {
		return c.Denied
	}
	rows := v.Rooms
	_, revision, err := rows.retiredFence(ctx, tx, oldKey, next.Seq)
	if err != nil {
		return err
	}
	old, err := rows.lock(ctx, tx, prior.Room.ID)
	if err != nil || !reflect.DeepEqual(old.room, prior.Room) || old.head >= next.Seq {
		return c.Stale
	}
	expected, err := rr.Rebind(prior, oldKey, next.Next, next.Seq, true)
	if err != nil || !reflect.DeepEqual(next, expected) {
		return c.Stale
	}
	fresh := oldKey
	if !next.Frozen {
		fresh = next.Next
		if _, live, err := rows.Directory.Current(ctx, tx, fresh); err != nil || !live {
			return c.Denied
		}
	}
	tag, err := rows.pair(ctx, c.Direct, prior.Peer, fresh)
	if err != nil {
		return err
	}
	s := roomState{room: expected.Room, head: next.Seq, policy: old.policy, pair: tag, route: &expected}
	if err = rows.save(ctx, tx, old, s); err != nil {
		return err
	}
	got, err := rows.lock(ctx, tx, s.room.ID)
	if err != nil || !reflect.DeepEqual(got, s) {
		return c.Stale
	}
	if err = dropRoomDrafts(ctx, tx, old.room.ID, oldKey); err != nil {
		return err
	}
	return invalidateRoom(ctx, tx, rows.Environment, old.room.ID, revision, old.room.Version)
}

func (v GroupRows) writeRetiredGroup(ctx context.Context, tx *sql.Tx, prior g.Group, result g.Result) error {
	if len(result.Revoke) != 1 || result.Next.ID != prior.ID || !result.Rotate {
		return c.Stale
	}
	k, cut := result.Revoke[0], result.Next.Last
	rows := v.Rooms
	claim, control, err := rows.retiredFence(ctx, tx, k, cut)
	if err != nil {
		return err
	}
	old, err := rows.lock(ctx, tx, prior.ID)
	if err != nil || old.head >= cut || !sameStoredGroup(old.group.value, prior) {
		return c.Stale
	}
	want, err := g.Depart(old.group.value, k, cut)
	if err != nil || !groupEquivalent(want, result) {
		return c.Stale
	}
	turn := groupWrite{v: v, ctx: ctx, tx: tx, old: old, seq: cut}
	next, err := turn.nextState(want)
	if err != nil {
		return err
	}
	if err = turn.metadata(next); err != nil {
		return err
	}
	if err = rows.save(ctx, tx, old, next); err != nil {
		return err
	}
	if err = rows.recordDeparture(ctx, tx, k, claim, want); err != nil {
		return err
	}
	if want.Next.Closed {
		// The last seat was the retired owner. There is no live actor. Only
		// the exact verified departure and consumed fence authorize this clear.
		if len(old.group.value.Members) != 1 || groupOwner(old.group.value) != k {
			return c.Denied
		}
		clean := r.Clean{Marker: r.Tombstone{Room: prior.ID, Scope: "all", Reason: "clear", Revision: next.room.Version, Through: cut},
			Invalidate: []string{"receipt", "pin", "quote", "preview", "draft_link", "index", "object_grant", "backup_journal", "unread", "other_devices"}}
		work, err := json.Marshal(clean.Invalidate)
		if err != nil {
			return c.Unavailable
		}
		if err = roomExec(ctx, tx, `INSERT INTO authority.group_clear(environment,room_id,revision,through,work) VALUES($1,$2,$3,$4,$5::jsonb)`,
			rows.Environment, prior.ID, next.room.Version, cut, string(work)); err != nil {
			return err
		}
		if err = releaseAuthorizedCharges(ctx, tx, rows.Environment, clean); err != nil {
			return err
		}
		if err = dropRoomDrafts(ctx, tx, prior.ID, c.Key{}); err != nil {
			return err
		}
	} else {
		got, err := rows.lock(ctx, tx, prior.ID)
		if err != nil || got.head != cut || !sameStoredGroup(got.group.value, want.Next) {
			return c.Stale
		}
		if err = dropRoomDrafts(ctx, tx, prior.ID, k); err != nil {
			return err
		}
	}
	return invalidateRoom(ctx, tx, rows.Environment, prior.ID, control, old.room.Version)
}

// Internal A4 group effect. A4 separately records its single restart
// operation and direct-peer changes. Never duplicate those changes here.
func (v RoomRows) recordDeparture(ctx context.Context, tx *sql.Tx, k c.Key, claim string, result g.Result) error {
	group := result.Next
	event, err := c.NewEventID()
	if err != nil {
		return err
	}
	id, err := c.NewEventID()
	if err != nil {
		return err
	}
	cmd := c.Command{Actor: k, Kind: "group.departed", Resource: group.ID, ID: id, ContentBinding: claim}
	if err = roomExec(ctx, tx, `INSERT INTO m2.operations(owner_id,generation,operation_id,kind,resource,binding,event_id,subject,item_seq,revision,committed_at)
 VALUES($1,$2,$3,'group.departed',$4,$5,$6,$4,$7,$8,clock_timestamp())`, k.ID, k.Generation, id, group.ID, claim, event, group.Last, group.Version); err != nil {
		return err
	}
	record := groupActionRecord{Command: cmd, EventID: event, Status: result.Status, Seq: group.Last, Revision: group.Version, Events: result.Events}
	if err = v.writeAction(ctx, tx, record); err != nil {
		return err
	}
	for _, member := range orderedRoomKeys(group.Members) {
		if _, live, err := v.Directory.Current(ctx, tx, member); err != nil {
			return err
		} else if !live {
			continue
		}
		change, err := c.NewEventID()
		if err != nil {
			return err
		}
		var offset uint64
		if tx.QueryRowContext(ctx, `INSERT INTO m2.streams AS x(owner_id,generation,through) VALUES($1,$2,1)
 ON CONFLICT(owner_id,generation) DO UPDATE SET through=x.through+1 RETURNING through`, member.ID, member.Generation).Scan(&offset) != nil || offset == 0 {
			return c.Unavailable
		}
		if err = roomExec(ctx, tx, `INSERT INTO m2.changes(owner_id,generation,seq,event_id,source_event,kind,room,subject,revision,message_seq)
 VALUES($1,$2,$3,$4,$5,'group.changed',$6,$6,$7,0)`, member.ID, member.Generation, offset, change, event, group.ID, group.Version); err != nil {
			return err
		}
	}
	return nil
}
