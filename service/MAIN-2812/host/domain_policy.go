package host

import (
	"context"
	"database/sql"
	"reflect"

	n "ultratel.local/chat/internal/alerts"
	c "ultratel.local/chat/internal/chatcore"
	flow "ultratel.local/chat/internal/chatflow"
	"ultratel.local/chat/internal/m3flow"
	p "ultratel.local/chat/internal/profile"
	inbox "ultratel.local/chat/m5inbox"
)

func (v *domainRun) attach(ports *ChatPorts) error {
	h := &ports.Host
	private := &h.Services.Private
	delivery := &ports.Deliveries
	previous := h.Replay
	if v.base == nil || v.live == nil || previous == nil || h.Open == nil || private.Flags != nil ||
		private.Inbox.Load == nil || private.History.Thread != nil || private.History.SQLThread != nil || delivery.Snapshot == nil ||
		delivery.Environment != "staging" {
		return errChatUnavailable
	}
	h.Replay = func(ctx context.Context, tx *sql.Tx, a c.Actor, r c.Receipt) error {
		if tx == nil || !v.live(ctx) || a.Authorize() != nil || a.Key() != r.Command.Actor {
			return c.Denied
		}
		prior := a
		prior.Registry = a.Registry.Copy()
		if err := previous(ctx, tx, prior, r); err != nil {
			return err
		}
		if !v.live(ctx) {
			return c.Unavailable
		}
		if err := v.base.CheckReplay(ctx, tx, a, r); err != nil {
			return err
		}
		if !v.live(ctx) {
			return c.Unavailable
		}
		return nil
	}
	private.Flags = v.base.OpenFlags
	// RunConnectedChat installs h.Open once after confirming that both
	// history thread providers are unbound. Preserve that ownership check.
	private.Inbox.Load = v.inbox(private.Inbox.Load)
	delivery.Snapshot = v.alerts(delivery.Environment, delivery.Snapshot)
	return nil
}

// Preserve the original protected snapshot, cursor and projection guards.
// The same SQL flags and preferences are used by the inbox and mutations.
func (v *domainRun) inbox(load m3flow.InboxSource) m3flow.InboxSource {
	return func(ctx context.Context, tx *sql.Tx, a c.Actor, in flow.InboxReadRequest) (p.Directory, []flow.RowState, error) {
		if tx == nil || !v.live(ctx) || a.Authorize() != nil {
			return p.Directory{}, nil, c.Denied
		}
		prior := a
		prior.Registry = a.Registry.Copy()
		d, states, err := load(ctx, tx, prior, in)
		if err != nil {
			return p.Directory{}, nil, err
		}
		if states == nil || !d.Live(a.Key()) || !v.live(ctx) {
			return p.Directory{}, nil, c.Denied
		}
		states, err = v.base.BindInbox(ctx, tx, a, states)
		if err != nil {
			return p.Directory{}, nil, err
		}
		if !v.live(ctx) {
			return p.Directory{}, nil, c.Unavailable
		}
		return d, states, nil
	}
}

// PIN-locked push plans retain the original NoticeActor. No general
// session or message body is opened while checking invalidations.
func (v *domainRun) alerts(env string, load m3flow.AlertSnapshot) m3flow.AlertSnapshot {
	notice := inbox.NoticeActor(env)
	return func(ctx context.Context, tx *sql.Tx, a c.Actor, id string) (n.Target, p.Directory, n.Prefs, n.Event, error) {
		fail := func(err error) (n.Target, p.Directory, n.Prefs, n.Event, error) {
			return n.Target{}, p.Directory{}, n.Prefs{}, n.Event{}, err
		}
		if tx == nil || !v.live(ctx) || notice == nil || !a.Registry.Current(a.Ticket) {
			return fail(c.Denied)
		}
		prior := a
		prior.Registry = a.Registry.Copy()
		target, d, reported, event, err := load(ctx, tx, prior, id)
		if err != nil {
			return fail(err)
		}
		k := a.Key()
		if !v.live(ctx) || event.ID != id || event.To != k || target.Ticket != a.Ticket || target.Environment != env ||
			reported.Owner != (c.Key{}) && reported.Owner != k {
			return fail(c.Denied)
		}
		prefs, err := v.base.NoticePreferences(ctx, tx, k)
		if err != nil {
			return fail(err)
		}
		if !reflect.DeepEqual(reported, n.Prefs{}) && !reflect.DeepEqual(reported, prefs) {
			return fail(c.Stale)
		}
		if event.Kind == "message" || event.Kind == "reaction" {
			var visible bool
			const query = `SELECT EXISTS(SELECT FROM m2.message_rows m JOIN authority.room r ON r.room_id=m.room
   WHERE r.environment=$1 AND r.room_id=$2 AND r.revision=$3 AND m.seq=$4 AND r.head>=m.seq
   AND NOT EXISTS (SELECT FROM authority.message_cleanup c WHERE c.environment=r.environment
   AND c.room=m.room AND c.message_id=m.id AND c.seq=m.seq
   AND (c.visibility='all' OR (c.owner_id=$5 AND c.generation=$6))))`
			if tx.QueryRowContext(ctx, query, env, event.Room.ID, event.Room.Version, event.Seq, k.ID, k.Generation).Scan(&visible) != nil {
				return fail(c.Unavailable)
			}
			if !visible {
				return fail(c.Denied)
			}
		}
		current, err := notice(ctx, tx, a.Ticket)
		if err != nil || current.Ticket != a.Ticket || current.Key() != k || current.At.Before(a.At) || !v.live(ctx) {
			return fail(c.Denied)
		}
		if _, err = n.DeliverAlert(current, target, d, prefs, event); err != nil {
			return fail(err)
		}
		if !v.live(ctx) {
			return fail(c.Unavailable)
		}
		return target, d, prefs, event, nil
	}
}
