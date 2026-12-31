package m3flow

import (
	"context"
	"database/sql"
	"maps"
	"reflect"
	"slices"
	"time"

	n "ultratel.local/chat/internal/alerts"
	c "ultratel.local/chat/internal/chatcore"
	flow "ultratel.local/chat/internal/chatflow"
	i "ultratel.local/chat/internal/inbox"
	p "ultratel.local/chat/internal/profile"
)

// Store only flags that are not derived from alert preferences. A timed
// mute expires without a write and cannot be revived by an unrelated pin.
type baseFlags struct {
	Pinned, Reminder bool
	ReadThrough      uint64
}

type flagRows struct {
	unit      *baseTx
	previous  i.Flags
	latestSeq uint64
	expiry    time.Time
}

func (v *SQLBase) OpenFlags(ctx context.Context, tx *sql.Tx) (FlagDomain, error) {
	b, err := v.transaction(ctx, tx)
	if err != nil {
		return nil, err
	}
	return &flagRows{unit: b}, nil
}

func (b *baseTx) flags(a c.Actor, x RoomContent, prefs n.Prefs) (i.Flags, error) {
	k, id := a.Key(), x.Room.ID
	out := i.Flags{Viewer: k, Room: id, Muted: prefs.ByRoom[id].Active(a.At)}
	var sealed []byte
	err := b.tx.QueryRowContext(b.ctx, `SELECT revision,sealed FROM authority.inbox_flags
 WHERE environment=$1 AND owner_id=$2 AND generation=$3 AND room=$4 FOR UPDATE`,
		b.service.rooms.Environment, k.ID, k.Generation, id).Scan(&out.Revision, &sealed)
	if err != nil && err != sql.ErrNoRows {
		return i.Flags{}, c.Unavailable
	}
	var recorded uint64
	if b.tx.QueryRowContext(b.ctx, `SELECT COALESCE(max(revision),0) FROM m2.operations
 WHERE owner_id=$1 AND generation=$2 AND kind='setFlags' AND resource=$3`, k.ID, k.Generation, id).Scan(&recorded) != nil {
		return i.Flags{}, c.Unavailable
	}
	if recorded != out.Revision || recorded > roomLimit {
		return i.Flags{}, c.Stale
	}
	if err == nil {
		var stored baseFlags
		if out.Revision == 0 {
			return i.Flags{}, c.Stale
		}
		if err = b.service.vault.reveal(b.ctx, b.service.aad("flags", []any{k, id, out.Revision}), sealed, &stored); err != nil {
			return i.Flags{}, err
		}
		if stored.ReadThrough > x.Through {
			return i.Flags{}, c.Stale
		}
		out.Pinned, out.Reminder, out.ReadThrough = stored.Pinned, stored.Reminder, stored.ReadThrough
	}
	if err = b.terminal(); err != nil {
		return i.Flags{}, err
	}
	if out.Muted != prefs.ByRoom[id].Active(b.latest) {
		return i.Flags{}, c.Stale
	}
	return out, nil
}

// BindInbox keeps the supervisor's locked, viewer-specific item stream.
// Recheck each active room version and seat against the primary before
// adding flags. A page takes one preference lock, regardless of room count.
func (v *SQLBase) BindInbox(ctx context.Context, tx *sql.Tx, a c.Actor, states []flow.RowState) ([]flow.RowState, error) {
	if states == nil {
		return nil, c.Unavailable
	}
	b, err := v.transaction(ctx, tx)
	if err != nil {
		return nil, err
	}
	if err = b.begin(a, "inbox"); err != nil {
		return nil, err
	}
	prefs, err := v.NoticePreferences(ctx, tx, a.Key())
	if err != nil {
		return nil, err
	}
	out := slices.Clone(states)
	var muteExpiry time.Time
	for index := range out {
		x := &out[index]
		src := &x.Source
		room := src.Room
		if x.Preferences.Owner != (c.Key{}) && x.Preferences.Owner != a.Key() ||
			src.Flags.Viewer != (c.Key{}) && src.Flags.Viewer != a.Key() || src.Flags.Room != "" && src.Flags.Room != room.ID {
			return nil, c.Denied
		}
		if !reflect.DeepEqual(x.Preferences, n.Prefs{}) && !reflect.DeepEqual(x.Preferences, prefs) {
			return nil, c.Stale
		}
		x.Preferences = prefs
		if room.Kind == c.Official || room.Check(a) != nil {
			continue
		}
		stored, err := v.rooms.lock(ctx, tx, room.ID)
		if err != nil {
			return nil, err
		}
		current := stored.room
		if current.Kind == c.Group {
			current = stored.group.value.Room("text", a.At)
		}
		if current.Kind != room.Kind || current.Version != room.Version || current.Check(a) != nil ||
			len(current.Members) != len(room.Members) || src.PolicyRevision != 0 && src.PolicyRevision != stored.policy.Version ||
			src.Restart != nil && !reflect.DeepEqual(src.Restart, stored.route) {
			return nil, c.Stale
		}
		for key, seat := range current.Members {
			prior, ok := room.Members[key]
			if current.Kind == c.Group {
				prior.MaySend = seat.MaySend
			}
			if !ok || seat != prior {
				return nil, c.Stale
			}
		}
		// A Saved room uses an empty persisted role. Expose Owner only in
		// the inbox view of the authenticated sole member. Never write it back.
		if current.Kind == c.Saved {
			key := a.Key()
			seat, ok := current.Seat(key)
			if !ok || seat.Role != "" || len(current.Members) != 1 {
				return nil, c.Stale
			}
			seat.Role = c.Owner
			current.Members = map[c.Key]c.Seat{key: seat}
		}
		// Do not broaden a more restrictive snapshot's draft display rights.
		if !room.Members[a.Key()].MaySend {
			seat := current.Members[a.Key()]
			seat.MaySend = false
			current.Members[a.Key()] = seat
		}
		src.Room, src.Restart, src.PolicyRevision = current, stored.route, stored.policy.Version
		flags, err := b.flags(a, RoomContent{Room: current, Through: stored.head}, prefs)
		if err != nil {
			return nil, err
		}
		src.Flags.Muted = flags.Muted
		if src.Flags.Revision != 0 && src.Flags != flags {
			return nil, c.Stale
		}
		src.Flags = flags
		if flags.Muted {
			muteExpiry = earlierObjectTime(muteExpiry, prefs.ByRoom[room.ID].Until)
		}
	}
	// A later room lock can wait past the first room's mute deadline.
	// Keep the page consistent with one primary clock through handoff.
	if err = b.terminal(muteExpiry); err != nil {
		return nil, err
	}
	return out, nil
}

// ReadFlags is the single-room hook. It never returns flags for a
// different generation, an arbitrary requested viewer or an inactive seat.
func (v *SQLBase) ReadFlags(ctx context.Context, tx *sql.Tx, a c.Actor, id string) (i.Flags, error) {
	b, err := v.transaction(ctx, tx)
	if err != nil {
		return i.Flags{}, err
	}
	x, err := b.content(a, id, "")
	if err != nil {
		return i.Flags{}, err
	}
	prefs, err := v.NoticePreferences(ctx, tx, a.Key())
	if err != nil {
		return i.Flags{}, err
	}
	return b.flags(a, x, prefs)
}

func (b *baseTx) lastVisible(a c.Actor, x RoomContent) (uint64, time.Time, error) {
	var before uint64
	for {
		page, err := b.rows().LockPage(a, x.Room, before, 100)
		if err != nil {
			return 0, time.Time{}, err
		}
		// The tail can include older supplemental quote sources. Only the
		// ordered candidate page can determine the next history boundary.
		for _, msg := range page[:min(len(page), 100)] {
			if msg.Seq > x.Through || msg.Seq == 0 || before != 0 && msg.Seq >= before {
				return 0, time.Time{}, c.Stale
			}
			before = msg.Seq
			if msg.Live(a, x.Room) && !x.Directory.Blocked(a.Key(), msg.Author) {
				if msg.Sent.After(a.At) {
					return 0, time.Time{}, c.Stale
				}
				return msg.Seq, msg.Expires, nil
			}
		}
		if len(page) <= 100 {
			return 0, time.Time{}, nil
		}
		if err = b.terminal(); err != nil {
			return 0, time.Time{}, err
		}
	}
}

func (w *flagRows) ResolveFlags(a c.Actor, id string) (p.Directory, c.Room, i.Flags, n.Prefs, uint64, string, error) {
	fail := func(err error) (p.Directory, c.Room, i.Flags, n.Prefs, uint64, string, error) {
		return p.Directory{}, c.Room{}, i.Flags{}, n.Prefs{}, 0, "", err
	}
	if w == nil || w.unit == nil {
		return fail(c.Unavailable)
	}
	b := w.unit
	if err := b.begin(a, "flags"); err != nil {
		return fail(err)
	}
	x, err := b.content(a, id, "")
	if err != nil {
		return fail(err)
	}
	prefs, err := b.service.NoticePreferences(b.ctx, b.tx, a.Key())
	if err != nil {
		return fail(err)
	}
	flags, err := b.flags(a, x, prefs)
	if err != nil {
		return fail(err)
	}
	last, expiry, err := b.lastVisible(a, x)
	if err != nil {
		return fail(err)
	}
	event, err := c.NewEventID()
	if err != nil {
		return fail(err)
	}
	if flags.Muted {
		expiry = earlierObjectTime(expiry, prefs.ByRoom[id].Until)
	}
	if err = b.terminal(expiry); err != nil {
		return fail(err)
	}
	if flags.Muted != prefs.ByRoom[id].Active(b.latest) {
		return fail(c.Stale)
	}
	w.previous, w.latestSeq, w.expiry, b.prefs, b.roomVersion, b.head = flags, last, expiry, prefs, x.Room.Version, x.Through
	prefs.ByRoom = maps.Clone(prefs.ByRoom)
	return x.Directory, x.Room, flags, prefs, last, event, nil
}

func (w *flagRows) StoreFlags(next i.Flags, updated n.Prefs, expected, prior uint64) error {
	if w == nil || w.unit == nil {
		return c.Unavailable
	}
	b := w.unit
	a := b.actor
	if err := b.take(a, "flags"); err != nil {
		return err
	}
	k, id := a.Key(), w.previous.Room
	if id == "" || expected != w.previous.Revision || prior != b.prefs.Revision || expected >= roomLimit {
		return c.Stale
	}
	x, err := b.content(a, id, "")
	if err != nil {
		return err
	}
	if x.Room.Version != b.roomVersion || x.Through != b.head {
		return c.Stale
	}
	// Re-derive the exact permitted pair before either CAS. The rows and
	// the original membership are still locked in this same transaction.
	valid := false
	for _, action := range []string{"pin", "unpin", "mute", "unmute", "read", "unread"} {
		f, s, e := flow.Flag(a, x.Room, w.previous, b.prefs, expected, w.latestSeq, action)
		if e == nil && f == next && reflect.DeepEqual(s, updated) {
			valid = true
			break
		}
	}
	if !valid {
		return c.Denied
	}
	if updated.Revision != prior {
		if err = b.savePreferences(b.prefs, updated, id); err != nil {
			return err
		}
	}
	sealed, err := b.service.vault.protect(b.ctx, b.service.aad("flags", []any{k, id, next.Revision}), baseFlags{next.Pinned, next.Reminder, next.ReadThrough})
	if err != nil {
		return err
	}
	args := []any{b.service.rooms.Environment, k.ID, k.Generation, id, next.Revision, sealed}
	query := `INSERT INTO authority.inbox_flags(environment,owner_id,generation,room,revision,sealed)
 VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT DO NOTHING`
	if expected != 0 {
		args = append(args, expected)
		query = `UPDATE authority.inbox_flags SET revision=$5,sealed=$6 WHERE environment=$1 AND owner_id=$2 AND generation=$3
 AND room=$4 AND revision=$7`
	}
	if err = roomExec(b.ctx, b.tx, query, args...); err != nil {
		return err
	}
	if err = b.terminal(w.expiry); err != nil {
		return err
	}
	if next.Muted != updated.ByRoom[id].Active(b.latest) {
		return c.Stale
	}
	return nil
}
