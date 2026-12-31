package m3flow

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"reflect"
	"sort"
	"time"

	c "ultratel.local/chat/internal/chatcore"
	flow "ultratel.local/chat/internal/chatflow"
	m "ultratel.local/chat/internal/messages"
	p "ultratel.local/chat/internal/profile"
)

func (v RoomRows) copySnapshot(ctx context.Context, tx *sql.Tx, a c.Actor, in CopyInput, src m.Message, claim copyDelivery, alloc m.Allocation, event string) (flow.State, Boundary, error) {
	fail := func(err error) (flow.State, Boundary, error) { return flow.State{}, Boundary{}, err }
	if !validSession(a) || !validCopyInput(in) || alloc.ID == "" || alloc.ID == src.ID || alloc.Seq == 0 || event == "" {
		return fail(c.Denied)
	}
	ids := []string{in.Chat}
	if in.Chat != in.Target {
		ids = append(ids, in.Target)
		sort.Strings(ids)
	}
	rooms := map[string]roomState{}
	keys := map[c.Key]bool{a.Key(): true}
	if in.ShowAuthor {
		keys[src.Author] = true
	}
	for _, id := range ids {
		s, err := v.lock(ctx, tx, id)
		if err != nil {
			return fail(err)
		}
		if s.room.Check(a) != nil || s.room.Kind == c.Official {
			return fail(c.Denied)
		}
		if s.room.Kind == c.Group {
			if err = v.authorize(ctx, tx, a.Key(), id); err != nil {
				return fail(err)
			}
		}
		for k, seat := range s.room.Members {
			if seat.Active {
				keys[k] = true
			}
		}
		rooms[id] = s
	}
	from, to := rooms[in.Chat], rooms[in.Target]
	if from.room.Version != claim.FromVersion || to.room.Version != claim.ToVersion || src.Seq > from.head ||
		in.Chat == in.Target && src.Seq >= alloc.Seq || to.head != alloc.Seq || to.policy.EffectiveAfter >= alloc.Seq ||
		alloc.Policy != 0 && alloc.Policy != to.policy.Version {
		return fail(c.Stale)
	}
	original, err := (m.MessageRows{Ctx: ctx, Tx: tx}).Load(in.Chat, in.Source)
	if err != nil || !reflect.DeepEqual(original, src) {
		return fail(c.Stale)
	}
	directory, err := v.liveDirectory(ctx, tx, keys)
	if err != nil {
		return fail(err)
	}
	limits, err := v.limits(ctx, tx, a.Key())
	if err != nil {
		return fail(err)
	}
	cap, ok := limits.TTL["message"]
	if !ok {
		return fail(c.Unavailable)
	}
	alloc.Policy = to.policy.Version
	state := flow.State{Directory: directory, Room: to.room, From: from.room, Policy: to.policy, Cap: cap, Allocation: alloc, EventID: event}
	boundary := Boundary{Kind: claim.Class, Limits: limits}
	switch to.room.Kind {
	case c.Direct:
		peer, ok := to.room.Peer(a.Key())
		if !ok {
			return fail(c.Denied)
		}
		boundary.Destination = peer
		if to.route != nil {
			boundary.Route = to.route
			boundary.RetiredPeer = true
		}
	case c.Group:
		boundary.Membership = to.group.value
		state.Room = boundary.Membership.Room(claim.Class, a.At)
	case c.Saved:
	default:
		return fail(c.Denied)
	}
	if err = copyAllowed(a, in, src, claim, state, boundary); err != nil {
		return fail(err)
	}
	return state, boundary, nil
}

// CheckCopyReplay verifies the independent live destination. Expiry of
// the original never grants access and does not invalidate a surviving copy.
func (v RoomRows) CheckCopyReplay(ctx context.Context, tx *sql.Tx, a c.Actor, r c.Receipt) error {
	cmd := r.Command
	if cmd.Kind != "copyMessage" || cmd.Actor != a.Key() || r.EventID == "" || r.Subject == "" || r.Seq == 0 || r.Revision != 1 {
		return c.Denied
	}
	room, _, err := v.LockRoom(ctx, tx, a.Key(), cmd.Resource)
	if err != nil {
		return err
	}
	msg, err := (m.MessageRows{Ctx: ctx, Tx: tx}).Load(cmd.Resource, r.Subject)
	if err != nil || msg.ClientID != cmd.ID || msg.Seq != r.Seq || msg.Version < r.Revision || msg.Author != a.Key() || !msg.Live(a, room) {
		return c.Denied
	}
	scope, err := readScopeHash(a.Ticket)
	if err != nil {
		return err
	}
	var ref string
	var sealed []byte
	var version uint64
	var until time.Time
	const query = `SELECT x.ref,x.sealed,l.ref_version,l.until_at FROM authority.copy_delivery x JOIN m2.reference_leases l ON l.ref=x.ref
 WHERE x.environment=$1 AND x.event_id=$2 AND x.message_id=$3 AND x.seq=$4 AND x.binding=$5
 AND l.owner_id=$6 AND l.generation=$7 AND l.room=$8 AND l.scope_hash=$9 AND l.purpose='copy_message' AND l.revoked FOR SHARE OF x,l`
	if tx.QueryRowContext(ctx, query, v.Environment, r.EventID, r.Subject, r.Seq, cmd.ContentBinding, a.Key().ID, a.Key().Generation, room.ID, scope).Scan(&ref, &sealed, &version, &until) != nil ||
		ref == "" || len(sealed) == 0 || len(sealed) > (4<<20)+32 {
		return c.Stale
	}
	raw, err := v.Open(ctx, v.completedCopyAAD(cmd, ref), sealed)
	defer clear(raw)
	var done copyCompletion
	if err != nil || len(raw) == 0 || len(raw) > 4<<20 || bytes.Equal(raw, sealed) || json.Unmarshal(raw, &done) != nil {
		return c.Stale
	}
	canonical, err := json.Marshal(done)
	defer clear(canonical)
	d, alloc := done.Delivery, done.Allocation
	if err != nil || !bytes.Equal(canonical, raw) || !bytes.Equal(done.Scope, scope) || done.Event != r.EventID ||
		alloc.ID != r.Subject || alloc.Seq != r.Seq || alloc.Policy == 0 || alloc.Policy != msg.Policy ||
		d.Command != cmd || d.Envelope.Ref != ref || d.Envelope.Version != version || !d.Until.Equal(until) ||
		!d.Envelope.Bound(a.Key(), room.ID, "message") || msg.Version == 1 && msg.Body != d.Envelope {
		return c.Stale
	}
	fresh, err := v.refresh(ctx, tx, a)
	if err != nil || !msg.Live(fresh, room) {
		return c.Denied
	}
	return nil
}

func copyAllowed(a c.Actor, in CopyInput, src m.Message, claim copyDelivery, state flow.State, b Boundary) error {
	d, room, from, alloc := state.Directory, state.Room, state.From, state.Allocation
	if !validSession(a) || !d.Live(a.Key()) || room.Check(a) != nil || !room.CanSee(a.Key(), alloc.Seq) ||
		!room.Members[a.Key()].MaySend || room.ID != in.Target || from.ID != in.Chat || !src.Live(a, from) ||
		src.Version != in.Revision || src.ID != in.Source || src.Media != (m.Reference{}) || !copyClass(src.Kind, b.Kind) ||
		src.Kind == "poll" && room.Kind != c.Group || !claim.Until.After(a.At) || !claim.Envelope.Bound(a.Key(), in.Target, "message") ||
		claim.Envelope.Ref != in.Envelope || b.Limits.Revision == 0 || state.Policy.Version != alloc.Policy {
		return c.Denied
	}
	if from.Kind == c.Direct {
		peer, ok := from.Peer(a.Key())
		if !ok || d.Blocked(a.Key(), peer) {
			return c.Denied
		}
	}
	if in.ShowAuthor {
		if d.Blocked(src.Author, a.Key()) {
			return c.Denied
		}
		for k := range room.Members {
			if room.CanSee(k, alloc.Seq) && d.Live(k) && d.Blocked(k, src.Author) {
				return c.Denied
			}
		}
	}
	switch room.Kind {
	case c.Group:
		if b.Membership.ID != room.ID || b.Membership.Version != room.Version || !b.Membership.Can(a.Key(), b.Kind, c.Key{}, a.At) {
			return c.Denied
		}
	case c.Direct:
		peer, ok := room.Peer(a.Key())
		if !ok || peer != b.Destination || !room.CanSee(peer, alloc.Seq) || !d.ResolvePolicy(peer, a.Key(), p.Message) {
			return c.Denied
		}
		if b.RetiredPeer {
			if b.Route == nil || b.Route.Room.ID != room.ID || b.Route.Accept(a, d, peer, room.Version, alloc.Seq, 0) != nil {
				return c.Denied
			}
		} else if b.Route != nil {
			return c.Stale
		}
	case c.Saved:
	default:
		return c.Denied
	}
	return nil
}
