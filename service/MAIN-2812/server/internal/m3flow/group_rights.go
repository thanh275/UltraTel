package m3flow

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	c "ultratel.local/chat/internal/chatcore"
	m "ultratel.local/chat/internal/messages"
	r "ultratel.local/chat/internal/retention"
)

// GroupMaterial belongs to the authenticated issuer of an opaque value.
// Only the approved display label may be projected into D1. A pin refers
// to one exact message revision, and a timer carries a typed period.
type GroupMaterial struct {
	Label    string
	Timer    r.Period
	Message  string
	Revision uint64
}

func groupValue(in GroupInput) (string, string) {
	if in.Operation == "createGroup" {
		return in.Profile, "group_create"
	}
	switch in.Action {
	case "rename", "avatar", "description", "timer", "pin":
		return in.Value, "group_" + in.Action
	default:
		return "", ""
	}
}

func (x GroupMaterial) valid(in GroupInput, at time.Time) bool {
	switch in.Action {
	case "timer":
		_, err := x.Timer.End(at)
		return err == nil && x == (GroupMaterial{Timer: x.Timer})
	case "pin":
		return privateRouteID.MatchString(x.Message) && x.Revision > 0 && x.Revision < roomLimit && x == (GroupMaterial{Message: x.Message, Revision: x.Revision})
	default:
		return x.Label != "" && strings.TrimSpace(x.Label) == x.Label && utf8.ValidString(x.Label) && strings.IndexFunc(x.Label, unicode.IsControl) < 0 && x == (GroupMaterial{Label: x.Label})
	}
}

// Called under authorize's serializable d1.control lock. The room key is
// shared with direct and saved rooms and survives group closure. A partial
// message index must not turn into the history of a newly created group.
func (v RoomRows) groupCreateVacant(ctx context.Context, tx *sql.Tx, id string) error {
	const q = `SELECT EXISTS(SELECT FROM d1.groups WHERE id=$2)
 OR EXISTS(SELECT FROM authority.room WHERE environment=$1 AND room_id=$2)
 OR EXISTS(SELECT FROM m2.message_rows WHERE room=$2)`
	var taken bool
	if tx.QueryRowContext(ctx, q, v.Environment, id).Scan(&taken) != nil || ctx.Err() != nil {
		return c.Unavailable
	}
	if taken {
		return c.Stale
	}
	return nil
}

func (v RoomRows) materialLease(ctx context.Context, tx *sql.Tx, a c.Actor, cmd c.Command, in GroupInput) ([]byte, time.Time, error) {
	var zero time.Time
	if !validSession(a) || validateGroupWrite(in) != nil || !privateHeaderValid(cmd.ID, 512) {
		return nil, zero, c.Denied
	}
	expected, err := bindGroupInput(a.Ticket, cmd.ID, in)
	if err != nil || expected != cmd {
		return nil, zero, c.Denied
	}
	ref, purpose := groupValue(in)
	if !privateHeaderValid(ref, 512) || purpose == "" {
		return nil, zero, c.Invalid
	}
	if in.Operation == "createGroup" {
		if err = v.authorize(ctx, tx, a.Key(), ""); err != nil {
			return nil, zero, err
		}
		if err = v.groupCreateVacant(ctx, tx, cmd.Resource); err != nil {
			return nil, zero, err
		}
	} else if err = v.authorize(ctx, tx, a.Key(), cmd.Resource); err != nil {
		return nil, zero, err
	}
	digest, err := readScopeHash(a.Ticket)
	if err != nil {
		return nil, zero, err
	}
	var version uint64
	var expires time.Time
	const q = `SELECT ref_version,until_at FROM m2.reference_leases WHERE ref=$1 AND owner_id=$2 AND generation=$3 AND room=$4
 AND purpose=$5 AND scope_hash=$6 AND NOT revoked AND until_at>clock_timestamp() FOR UPDATE`
	if tx.QueryRowContext(ctx, q, ref, cmd.Actor.ID, cmd.Actor.Generation, in.Group, purpose, digest).Scan(&version, &expires) != nil ||
		version == 0 || !expires.After(a.At) || ctx.Err() != nil {
		return nil, zero, c.Denied
	}
	data, err := json.Marshal([]any{"authority.group_material.v1", v.Environment, cmd, ref, purpose, version})
	if err != nil {
		return nil, zero, c.Unavailable
	}
	return data, expires, nil
}

// StageGroupMaterial is an issuer-only extension to an existing reference
// lease in this tx. It accepts no client-asserted authority or time bounds.
func (v RoomRows) StageGroupMaterial(ctx context.Context, tx *sql.Tx, a c.Actor, cmd c.Command, in GroupInput, x GroupMaterial) error {
	aad, until, err := v.materialLease(ctx, tx, a, cmd, in)
	if err != nil {
		return err
	}
	if !x.valid(in, a.At) {
		return c.Invalid
	}
	// The issuer does not pass through groupWrite.lockOld or verify.
	if in.Operation == "createGroup" {
		// Only competing live, staged claims matter. Expired and revoked
		// leases cannot block reissuance. Prepare and Save reuse this claim.
		const q = `SELECT EXISTS(SELECT FROM m2.reference_leases l JOIN authority.group_material m ON m.ref=l.ref
 WHERE m.environment=$1 AND l.room=$2 AND l.purpose='group_create' AND l.ref<>$3
 AND NOT l.revoked AND l.until_at>clock_timestamp())`
		var claimed bool
		if tx.QueryRowContext(ctx, q, v.Environment, cmd.Resource, in.Profile).Scan(&claimed) != nil || ctx.Err() != nil {
			return c.Unavailable
		}
		if claimed {
			return c.Stale
		}
	} else {
		s, err := v.lock(ctx, tx, cmd.Resource)
		if err != nil {
			return err
		}
		fresh, err := v.refresh(ctx, tx, a)
		if err != nil {
			return err
		}
		a = fresh
		if s.room.Kind != c.Group || s.group.value.ID != cmd.Resource || s.room.Version != in.Version ||
			!s.group.value.Can(a.Key(), in.Action, c.Key{}, a.At) {
			return c.Denied
		}
	}
	raw, err := json.Marshal(x)
	if err != nil {
		return c.Invalid
	}
	defer clear(raw)
	sealed, err := v.SealGroup(ctx, aad, raw)
	if err != nil || len(sealed) == 0 || len(sealed) > (4<<20)+32 || ctx.Err() != nil {
		return c.Unavailable
	}
	ref, _ := groupValue(in)
	if err = roomExec(ctx, tx, `INSERT INTO authority.group_material(ref,environment,binding,sealed) VALUES($1,$2,$3,$4)`, ref, v.Environment, cmd.ContentBinding, sealed); err != nil {
		return err
	}
	return v.groupLeaseCurrent(ctx, tx, a, in, x, until)
}

func (v RoomRows) groupLeaseCurrent(ctx context.Context, tx *sql.Tx, a c.Actor, in GroupInput, x GroupMaterial, until time.Time) error {
	if in.Operation == "createGroup" {
		if err := v.groupCreateVacant(ctx, tx, in.Group); err != nil {
			return err
		}
	}
	fresh, err := v.refresh(ctx, tx, a)
	if err != nil {
		return err
	}
	var now time.Time
	if tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now) != nil || ctx.Err() != nil {
		return c.Unavailable
	}
	if now.IsZero() || !now.Before(until) || !fresh.At.Before(until) || !x.valid(in, now) {
		return c.Denied
	}
	return nil
}

func (v RoomRows) material(ctx context.Context, tx *sql.Tx, a c.Actor, cmd c.Command, in GroupInput, consume bool) (GroupMaterial, error) {
	var none, x GroupMaterial
	ref, purpose := groupValue(in)
	if ref == "" && purpose == "" {
		return none, nil
	}
	aad, until, err := v.materialLease(ctx, tx, a, cmd, in)
	if err != nil {
		return none, err
	}
	var sealed []byte
	if tx.QueryRowContext(ctx, `SELECT sealed FROM authority.group_material WHERE ref=$1 AND environment=$2 AND binding=$3 FOR UPDATE`, ref, v.Environment, cmd.ContentBinding).Scan(&sealed) != nil ||
		len(sealed) == 0 || len(sealed) > (4<<20)+32 {
		return none, c.Denied
	}
	raw, err := v.OpenGroup(ctx, aad, sealed)
	defer clear(raw)
	if err != nil || json.Unmarshal(raw, &x) != nil || !x.valid(in, a.At) {
		return none, c.Stale
	}
	canonical, err := json.Marshal(x)
	defer clear(canonical)
	if err != nil || !bytes.Equal(raw, canonical) || ctx.Err() != nil {
		return none, c.Stale
	}
	if consume {
		scope, err := readScopeHash(a.Ticket)
		if err != nil {
			return none, err
		}
		const revoke = `UPDATE m2.reference_leases SET revoked=true WHERE ref=$1 AND purpose=$2 AND room=$3 AND until_at=$4
 AND owner_id=$5 AND generation=$6 AND scope_hash=$7 AND until_at>clock_timestamp() AND NOT revoked`
		if err = roomExec(ctx, tx, revoke, ref, purpose, in.Group, until, cmd.Actor.ID, cmd.Actor.Generation, scope); err != nil {
			return none, err
		}
	}
	if err = v.groupLeaseCurrent(ctx, tx, a, in, x, until); err != nil {
		return none, err
	}
	return x, nil
}

func (v RoomRows) groupPolicy(ctx context.Context, tx *sql.Tx, a c.Actor, s roomState, seq uint64, x GroupMaterial) (r.Policy, error) {
	limits, err := v.limits(ctx, tx, a.Key())
	if err != nil {
		return r.Policy{}, err
	}
	cap, ok := limits.TTL["message"]
	if !ok || s.policy.Version >= roomLimit {
		return r.Policy{}, c.Stale
	}
	fresh, err := v.refresh(ctx, tx, a)
	if err != nil {
		return r.Policy{}, err
	}
	return r.SetPolicy(fresh, s.group.value.Room("text", fresh.At), s.policy, s.policy.Version, seq, x.Timer, cap)
}

func (v RoomRows) pin(ctx context.Context, tx *sql.Tx, a c.Actor, s roomState, x GroupMaterial) error {
	rows := m.MessageRows{Ctx: ctx, Tx: tx}
	prior, err := rows.Load(s.room.ID, x.Message)
	if err != nil {
		return err
	}
	if prior.Version != x.Revision || prior.Seq > s.head || prior.SharedPin {
		return c.Stale
	}
	current, err := v.refresh(ctx, tx, a)
	if err != nil {
		return err
	}
	directory, err := v.liveDirectory(ctx, tx, map[c.Key]bool{current.Key(): true})
	if err != nil {
		return err
	}
	fresh, err := v.refresh(ctx, tx, current)
	if err != nil {
		return err
	}
	room := s.group.value.Room("text", fresh.At)
	next, err := m.Interact(fresh, directory, room, prior, x.Revision, "pin", "", "all")
	if err != nil {
		return err
	}
	if err = rows.Store(x.Revision, next); err != nil {
		return err
	}
	// Hold the same row. A delayed write must not publish a now-expired pin.
	last, err := v.refresh(ctx, tx, fresh)
	if err != nil {
		return err
	}
	var now time.Time
	if tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now) != nil || ctx.Err() != nil {
		return c.Unavailable
	}
	if prior.Gone(now) || !prior.Live(last, s.group.value.Room("text", last.At)) {
		return c.Denied
	}
	return nil
}
