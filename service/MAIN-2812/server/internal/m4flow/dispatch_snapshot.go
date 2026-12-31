package m4flow

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"time"

	"ultratel.local/chat/internal/access"
	"ultratel.local/chat/internal/calls"
	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
	"ultratel.local/chat/internal/m3flow"
	p "ultratel.local/chat/internal/profile"
	"ultratel.local/chat/internal/rtc"
)

// DispatchSnapshot is local to the SQL reader. It is never a wire payload.
// Source binds the exact ordinal to the original proof, decision and writer.
type DispatchSnapshot struct {
	State    Snapshot
	Notice   Notice
	Sequence uint64
	Binding  rtc.Binding
	Fence    rtc.Fence
	Source   [32]byte
	Until    time.Time
}

func (DispatchSnapshot) MarshalJSON() ([]byte, error) { return nil, c.Denied }
func (d *DispatchSnapshot) cap(deadline time.Time) {
	if !deadline.IsZero() && (d.Until.IsZero() || deadline.Before(d.Until)) {
		d.Until = deadline.UTC()
	}
}

type dispatchRow struct {
	directRoom                    bool
	cmd                           c.Command
	event                         string
	ordinal                       int64
	proof, owner, result, binding []byte
	seat, through, issued, epoch  uint64
	at                            time.Time
}

// Read through the original command, not the most recent call revision.
// A single decision can settle several calls, so e.subject need not be
// the call being invalidated and o.sequence need not equal b.sequence.
func (d *DispatchSnapshot) source(ctx context.Context, tx *sql.Tx, t devices.Ticket, seq uint64) (dispatchRow, error) {
	var x dispatchRow
	var cmdHash []byte
	var recipient sql.NullString
	var generation sql.NullInt64
	n := &d.Notice
	const q = `SELECT b.event,b.ordinal,b.kind,b.call_id,b.room,b.recipient,b.generation,b.revision,
 b.seat,b.revoked_through,b.binding,e.proof,e.result_digest,e.decided,e.seat,e.epoch,
 r.command_digest,r.owner_digest,o.actor,o.generation,o.operation_id,o.kind,o.resource,o.binding
 FROM m4.call_outbox b JOIN m4.call_event e ON b.event=e.event
 JOIN m4.call_request r ON r.proof=e.proof AND r.event=e.event
 JOIN m4.operations o ON o.event_id=e.event
 WHERE b.sequence=$1 AND e.decided<=clock_timestamp() AND e.decided<r.expires
 AND NOT pg_is_in_recovery() AND current_setting('transaction_isolation')='serializable'
 FOR SHARE OF b,e,r,o`
	cmd := &x.cmd
	err := tx.QueryRowContext(ctx, q, seq).Scan(&x.event, &x.ordinal, &n.Kind, &n.Call, &n.Room, &recipient, &generation, &n.Revision,
		&x.seat, &x.through, &x.binding, &x.proof, &x.result, &x.at, &x.issued, &x.epoch, &cmdHash, &x.owner,
		&cmd.Actor.ID, &cmd.Actor.Generation, &cmd.ID, &cmd.Kind, &cmd.Resource, &cmd.ContentBinding)
	if err != nil || x.ordinal < 0 || len(x.event) != 64 || !cmd.Actor.Valid() || !bytes.Equal(cmdHash, nativeDigest("command", *cmd)) ||
		len(x.proof) != 32 || len(x.owner) != 32 || len(x.result) != 32 || !callIdentifier(n.Call) || !callIdentifier(n.Room) ||
		n.Revision == 0 || n.Revision > maxNoticeInteger || x.seat > maxNoticeInteger || x.through >= maxNoticeInteger {
		return x, c.Stale
	}
	who := (c.Actor{Ticket: t}).Key()
	// Only a room invitation may omit both addressing columns. Bind
	// an explicit invitation to the original actor before translating to
	// the canonical room notice. A direct row cannot use the subscriber path.
	if recipient.Valid || generation.Valid {
		if !recipient.Valid || !generation.Valid || generation.Int64 <= 0 || recipient.String != who.ID || uint64(generation.Int64) != who.Generation {
			return x, c.Denied
		}
		if n.Kind == "room.invited" {
			x.directRoom = true
		} else {
			n.To = who
		}
	} else if n.Kind != "room.invited" {
		return x, c.Denied
	}
	switch n.Kind {
	case "rtc.revoked", "room.removed", "room.requestMic":
		d.Binding = rtc.Bind(n.Room, n.Call, c.Actor{Ticket: t}, x.seat)
		if x.seat == 0 || !bytes.Equal(x.binding, nativeDigest("barrier", d.Binding)) {
			return x, c.Denied
		}
		if n.Kind == "rtc.revoked" || n.Kind == "room.removed" {
			var through uint64
			const barrier = `SELECT z.revoked_through FROM m4.call_barrier f JOIN m4.call_outbox z ON f.binding=z.binding
 WHERE z.event=$1 AND z.call_id=$2 AND z.room=$3 AND z.seat=$4 AND z.binding=$5
 AND z.recipient=$6 AND z.generation=$7 AND z.revision=$8 AND z.kind='rtc.revoked'
 AND z.revoked_through>=z.seat AND z.revoked_through<=f.through_epoch FOR SHARE OF f,z`
			if tx.QueryRowContext(ctx, barrier, x.event, n.Call, n.Room, x.seat, x.binding, who.ID, who.Generation, n.Revision).Scan(&through) != nil ||
				through >= maxNoticeInteger {
				return x, c.Denied
			}
			if n.Kind == "rtc.revoked" {
				if x.through != through {
					return x, c.Denied
				}
				d.Fence = rtc.Fence{Binding: d.Binding, Through: x.through}
			}
		}
	default:
		if x.seat != 0 || x.binding != nil {
			return x, c.Denied
		}
	}
	if n.Kind != "rtc.revoked" && x.through != 0 {
		return x, c.Denied
	}
	digest := nativeDigest("dispatch", []any{seq, x.event, x.ordinal, x.at.UTC(), x.proof, x.owner, cmdHash, x.result, *n, d.Binding, d.Fence})
	if len(digest) != 32 {
		return x, c.Unavailable
	}
	copy(d.Source[:], digest)
	d.Sequence = seq
	return x, nil
}

func (r *NativeRows) dispatchHistory(ctx context.Context, tx *sql.Tx, d *DispatchSnapshot, prior *Snapshot) error {
	n := d.Notice
	var data []byte
	var v uint64
	var e calls.Entry
	if tx.QueryRowContext(ctx, `SELECT sequence,data FROM m4.call_history WHERE id=$1 FOR SHARE`, n.Call).Scan(&v, &data) != nil ||
		r.open("history", n.Call, v, data, &e) != nil || e.ID != n.Call || e.Room != n.Room || e.Seq != v || !e.Audience[n.To] {
		return c.Denied
	}
	prior.Entries = map[string]calls.Entry{e.ID: e}
	switch n.Kind {
	case "call.historyRemoved":
		var ok int
		if v != n.Revision || !e.Hidden[n.To] || tx.QueryRowContext(ctx, `SELECT 1 FROM m4.call_erasure
 WHERE id=$1 AND room=$2 AND sequence=$3 AND viewer=$4 AND generation=$5 FOR SHARE`,
			n.Call, n.Room, v, n.To.ID, n.To.Generation).Scan(&ok) != nil || ok != 1 {
			return c.Denied
		}
	case "call.ended":
		if e.FinalRevision == 0 || e.FinalRevision != n.Revision {
			return c.Denied
		}
	case "call.silenced":
		// A prior invitation may have been cancelled before hang-up.
		if e.FinalRevision == 0 || e.FinalRevision < n.Revision {
			return c.Denied
		}
	case "call.history":
		if e.FinalRevision == 0 || e.FinalRevision != n.Revision || e.Hidden[n.To] {
			return c.Denied
		}
		d.cap(e.Expires)
	}
	return nil
}

// Keep reservation time separate from the original grant. Reserving an
// offer must not change the identity of the signed pending notice.
type dispatchScope struct {
	roomVersion, issued uint64
	subscription        sql.NullString
	reserved            sql.NullTime
}

// The writer captures either the explicit invitation or one specific
// subscriber lease. A later subscription cannot replace the original.
func (d *DispatchSnapshot) visibility(ctx context.Context, tx *sql.Tx, base *m3flow.SQLBase, scope dispatchScope) error {
	s, n := &d.State, d.Notice
	a := s.Actor
	room := s.room(n.Room)
	if room.ID != n.Room || room.Version == 0 || room.Version != scope.roomVersion ||
		n.Kind != "room.invited" && scope.subscription.Valid {
		return c.Denied
	}
	if err := base.CheckDispatchDirectory(ctx, tx, a, s.Directory, room); err != nil {
		return err
	}
	if room.Kind == c.Group && n.Kind != "call.history" {
		seat, ok := room.Seat(a.Key())
		if !ok || !seat.MaySend {
			return c.Denied
		}
	}
	if n.Kind != "room.invited" && n.Kind != "call.ringing" {
		return nil
	}
	prefs, err := base.NoticePreferences(ctx, tx, a.Key())
	if err != nil || prefs.Owner != a.Key() || !prefs.Calls {
		return c.Denied
	}
	if n.Kind == "call.ringing" {
		return nil
	}
	call := s.Active[n.Call]
	_, explicit := call.Invites[a.Key()]
	if room.Kind != c.Group || explicit == scope.subscription.Valid {
		return c.Denied
	}
	if explicit {
		return nil
	}
	if _, ok := room.Seat(call.Host); !ok {
		return c.Denied
	}
	const lease = `SELECT valid_until FROM authority.lease
 WHERE environment='staging' AND domain='calls' AND account_id=$1 AND generation=$2
 AND device_id=$3 AND device_epoch=$4 AND issued_epoch=$5 AND room_id=$6 AND group_id=$6
 AND reference<>'' AND encode(sha256(convert_to(reference,'UTF8')),'hex')=$7
 AND revoked_at IS NULL AND isfinite(valid_until) AND valid_until>clock_timestamp() FOR SHARE`
	var until time.Time
	t := a.Ticket
	if tx.QueryRowContext(ctx, lease, t.Scope.Account, t.Scope.Generation, t.Scope.Device, t.Epoch,
		scope.issued, room.ID, scope.subscription.String).Scan(&until) != nil || !a.At.Before(until) {
		return c.Denied
	}
	d.cap(until)
	return nil
}

// The native authority checked every occupied leg at Actor.At. Its session
// can expire sooner than the RTC seat while the permission reads wait.
func (d *DispatchSnapshot) legDeadline(ctx context.Context, tx *sql.Tx, link rtc.Binding) bool {
	reg := d.State.Registry[link.Who]
	m := reg.Machines[link.Device]
	hash := sha256.Sum256([]byte(link.Session))
	const q = `SELECT v.valid_until FROM authority.device v
 JOIN authority.principal p USING(environment,account_id,generation,pin_epoch)
 JOIN d1.accounts a ON (a.id,a.generation,a.epoch)=(v.account_id,v.generation,v.issued_epoch)
 WHERE v.environment='staging' AND v.account_id=$1 AND v.generation=$2
 AND v.device_id=$3 AND v.pin_epoch=$4 AND v.device_epoch=$5 AND v.session_digest=$6
 AND v.revision=$7 AND p.revision=$8 AND a.status='active' AND NOT v.revoked AND NOT v.remote_locked
 AND (v.blocked_until IS NULL OR v.blocked_until<=clock_timestamp())
 AND isfinite(v.valid_until) AND v.valid_until>clock_timestamp() FOR SHARE OF v,p,a`
	var until time.Time
	if tx.QueryRowContext(ctx, q, link.Who.ID, link.Who.Generation, link.Device, link.Generation, m.Epoch,
		hash[:], m.Revision, reg.Owner.Revision).Scan(&until) != nil || !d.State.Actor.At.Before(until) {
		return false
	}
	d.cap(until)
	return true
}

func (d *DispatchSnapshot) legs(ctx context.Context, tx *sql.Tx, x calls.Call) bool {
	if !valid(d.State, x) || x.Created.After(d.State.Actor.At) || x.Started.After(d.State.Actor.At) {
		return false
	}
	rows, err := tx.QueryContext(ctx, `SELECT actor,generation FROM m4.call_leg WHERE call_id=$1 ORDER BY actor,generation FOR SHARE`, x.ID)
	if err != nil {
		return false
	}
	defer rows.Close()
	keys := make([]c.Key, 0, len(x.Legs))
	for rows.Next() {
		var k c.Key
		if rows.Scan(&k.ID, &k.Generation) != nil {
			return false
		}
		l, ok := x.Legs[k]
		if !ok || l.Link.Who != k || l.Link.Call != x.ID || l.Link.Room != x.Room || l.Link.Seat == 0 || l.Epoch < l.Link.Seat ||
			l.Epoch > x.Revision || l.Lost.After(d.State.Actor.At) {
			return false
		}
		d.cap(l.Lease)
		if !l.Lost.IsZero() {
			d.cap(l.Lost.Add(30 * time.Second))
		}
		keys = append(keys, k)
	}
	if len(keys) != len(x.Legs) || rows.Err() != nil || rows.Close() != nil {
		return false
	}
	for _, k := range keys {
		if !d.legDeadline(ctx, tx, x.Legs[k].Link) {
			return false
		}
	}
	return true
}

// Only RTC delivery depends on a live transport observation. Its validity
// may end before the seat or the command proof, even under a shared lock.
func (d *DispatchSnapshot) transport(ctx context.Context, tx *sql.Tx) bool {
	const q = `SELECT expires FROM authority.call_transport
 WHERE environment='staging' AND protected AND ready AND observed_at<=$1
 AND expires>clock_timestamp() AND relay=$2 AND sfu=$3 AND direct=$4
 AND approved=$5 AND relay_only=$6 FOR SHARE`
	caps := d.State.Capabilities
	var until time.Time
	if !d.State.Ready || !caps.Ready || !caps.Protected ||
		tx.QueryRowContext(ctx, q, d.State.Actor.At, caps.RelayAuthenticated, caps.SFU,
			caps.Direct, caps.PeerAddressApproved, caps.ForceRelay).Scan(&until) != nil {
		return false
	}
	d.cap(until)
	return true
}

func (d *DispatchSnapshot) eligible(ctx context.Context, tx *sql.Tx, x calls.Call, row dispatchRow) bool {
	n, a := d.Notice, d.State.Actor
	k := a.Key()
	room := d.State.room(n.Room)
	if x.ID != n.Call || x.Room != n.Room || x.Revision != n.Revision || x.Removed[k] || !d.legs(ctx, tx, x) {
		return false
	}
	if n.Kind == "call.ringing" || n.Kind == "room.invited" {
		if _, joined := x.Legs[k]; joined {
			return false
		}
		if n.Kind == "room.invited" && (!x.Group || a.Authorize() != nil || !d.State.Groups[n.Room].Can(k, "call", c.Key{}, a.At)) {
			return false
		}
		invite, ok := x.Invites[k]
		if ok {
			if !x.Audience[k] || !x.Invited(a, room, d.State.Directory) {
				return false
			}
			d.cap(invite.Until)
			return true
		}
		// Subscriber without a direct invitation needs a separate original
		// calls subscription checked in the reader's transaction.
		return n.Kind == "room.invited" && x.Host != k && d.State.Directory.ResolvePolicy(k, x.Host, p.Call)
	}
	l := x.Legs[k]
	if !x.Audience[k] || a.Authorize() != nil || !x.Own(a) || !l.Link.Active(a) {
		return false
	}
	switch n.Kind {
	case "room.requestMic":
		return x.Group && row.cmd.Kind == "manageCallRoom" && d.Binding == l.Link
	case "room.tracks":
		return x.Group && row.cmd.Kind == "roomTracks" && row.cmd.Actor == k && bytes.Equal(row.owner, nativeDigest("owner", a.Ticket))
	case "room.joined", "room.changed":
		return x.Group
	case "call.reconnecting":
		return !l.Lost.IsZero()
	case "call.updated":
		return !x.Group
	case "call.answered":
		return !x.Group && row.cmd.Kind == "answerCall" && len(x.Legs) == 2
	case "call.videoRequested":
		return !x.Group && x.Request.Valid() && x.Request != k && row.cmd.Kind == "controlCall" && row.cmd.Actor == x.Request
	case "rtc.authorized", "rtc.quality":
		if row.cmd.Actor != k || row.cmd.Resource != x.ID || l.Epoch != row.epoch || l.Link.Seat != row.issued ||
			!bytes.Equal(row.owner, nativeDigest("owner", a.Ticket)) || !d.transport(ctx, tx) {
			return false
		}
		d.cap(row.at.Add(20 * time.Second))
		if n.Kind == "rtc.authorized" {
			return committedIssue(ctx, tx, a.Ticket, row.cmd, x)
		}
		return row.cmd.Kind == "reportMedia"
	}
	return false
}

// LockDispatch runs inside the actor's serializable primary transaction.
// It does not acquire transport capabilities or activate a media grant.
func (r *NativeRows) LockDispatch(ctx context.Context, tx *sql.Tx, t devices.Ticket, seq uint64, base *m3flow.SQLBase) (DispatchSnapshot, error) {
	var none, d DispatchSnapshot
	if base == nil || !r.ready(ctx) || r.env != "staging" || tx == nil || !t.Scope.Valid() || t.Session == "" || t.Epoch == 0 || seq == 0 || seq > maxNoticeInteger {
		return none, c.Denied
	}
	// Neither refreshing a ticket nor renewing a subscription can
	// extend the grant captured by the original writer. Hold that claim
	// through the same serializable observation as the outbox proof.
	var scope dispatchScope
	const original = `SELECT LEAST(f.original_until,v.valid_until),f.room_version,f.issued_epoch,f.subscription,f.reserved_until
 FROM m4.dispatch_target f JOIN authority.device v
 USING(environment,account_id,generation,device_id,device_epoch,pin_epoch,issued_epoch,session_digest)
 JOIN d1.accounts a ON (a.id,a.generation,a.epoch)=(v.account_id,v.generation,v.issued_epoch)
 WHERE f.environment='staging' AND f.sequence=$1 AND f.account_id=$2 AND f.generation=$3
 AND f.device_id=$4 AND f.device_epoch=$5 AND f.pin_epoch=$6 AND f.session_digest=$7
 AND f.original_until>clock_timestamp() AND v.valid_until>clock_timestamp()
 AND a.status='active' AND NOT v.revoked AND NOT v.remote_locked
 AND (v.blocked_until IS NULL OR v.blocked_until<=clock_timestamp())
 AND (f.state='pending' OR (f.state='sending' AND f.reserved_until>clock_timestamp()))
 FOR SHARE OF f,v,a`
	hash := sha256.Sum256([]byte(t.Session))
	if tx.QueryRowContext(ctx, original, seq, t.Scope.Account, t.Scope.Generation, t.Scope.Device, t.Epoch, t.Scope.PinEpoch, hash[:]).Scan(&d.Until, &scope.roomVersion, &scope.issued, &scope.subscription, &scope.reserved) != nil || d.Until.IsZero() {
		return none, c.Denied
	}
	d.Until = d.Until.UTC()
	row, err := d.source(ctx, tx, t, seq)
	if err != nil {
		return none, err
	}
	n := d.Notice
	in := Input{Cmd: c.Command{Actor: (c.Actor{Ticket: t}).Key(), Kind: "nativeControl"}}
	var prior Snapshot
	var active bool
	switch n.Kind {
	case "call.history", "call.ended", "call.historyRemoved":
		if err = r.dispatchHistory(ctx, tx, &d, &prior); err != nil {
			return none, err
		}
		if n.Kind == "call.history" {
			in.Room = n.Room
		}
	case "rtc.revoked", "room.removed":
	// An old device binding is enough to invalidate the revoked seat.
	// It is never authority for a replacement seat or any private content.
	case "call.silenced":
		state, err := r.read(ctx, tx, Input{Call: n.Call, Cmd: in.Cmd}, false)
		if err != nil {
			return none, err
		}
		x := state.Active[n.Call]
		if x.ID == "" {
			if err = r.dispatchHistory(ctx, tx, &d, &prior); err != nil {
				return none, err
			}
		} else if _, invited := x.Invites[n.To]; invited || x.Room != n.Room || !x.Audience[n.To] || x.Revision < n.Revision {
			return none, c.Denied
		}
	default:
		active = true
		in.Call = n.Call
		state, err := r.read(ctx, tx, in, false)
		if err != nil {
			return none, err
		}
		x := state.Active[n.Call]
		if x.ID != n.Call || x.Room != n.Room {
			return none, c.Denied
		}
		prior.Active = map[string]calls.Call{x.ID: x}
		if n.Kind == "room.invited" {
			in.People = []c.Key{x.Host}
		}
	}
	s, err := r.checkedLock(ctx, tx, t, in, prior)
	if err != nil || s.Actor.At.Before(row.at) || !s.Actor.Registry.Current(t) ||
		s.Actor.Registry.State(t.Scope.Device).Block(s.Actor.At) != access.Open {
		return none, c.Denied
	}
	d.State = s
	if active || n.Kind == "call.history" {
		if row.directRoom && scope.subscription.Valid {
			return none, c.Denied
		}
		if err := d.visibility(ctx, tx, base, scope); err != nil {
			return none, err
		}
	} else {
		// Invalidation is addressed to the original ticket and seat. A
		// removed member must still forget it after losing visibility.
		if n.To != s.Actor.Key() || scope.subscription.Valid || n.Kind == "call.historyRemoved" && s.Actor.Authorize() != nil {
			return none, c.Denied
		}
		k := s.Actor.Key()
		self := p.Person{Key: k, Active: true, Version: s.Directory.People[k].Version}
		d.State = Snapshot{Actor: s.Actor, Directory: p.Directory{People: map[c.Key]p.Person{k: self}}}
	}
	if active && !d.eligible(ctx, tx, s.Active[n.Call], row) {
		return none, c.Denied
	}
	if n.Kind == "call.history" {
		e := s.Entries[n.Call]
		room := s.room(n.Room)
		if !s.Directory.Live(n.To) || !room.CanSee(n.To, e.Seq) || e.Group != (room.Kind == c.Group) || s.Actor.Authorize() != nil {
			return none, c.Denied
		}
		if !e.Group {
			peer, ok := room.Peer(n.To)
			if !ok || s.Directory.Blocked(peer, n.To) {
				return none, c.Denied
			}
		}
	}
	end := d.Until
	if scope.reserved.Valid && scope.reserved.Time.Before(end) {
		end = scope.reserved.Time
	}
	var timely bool
	if !r.ready(ctx) || end.IsZero() || !s.Actor.At.Before(end) ||
		tx.QueryRowContext(ctx, `SELECT clock_timestamp()<$1::timestamptz`, end).Scan(&timely) != nil || !timely ||
		!time.Now().Before(end) || ctx.Err() != nil {
		return none, c.Denied
	}
	return d, nil
}
