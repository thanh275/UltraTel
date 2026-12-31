package m4flow

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"maps"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"ultratel.local/chat/internal/access"
	"ultratel.local/chat/internal/calls"
	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
	"ultratel.local/chat/internal/restart"
	"ultratel.local/chat/internal/rtc"
)

// Only bounded strings and concrete value types with JSON encodings enter
// these digests. Distinguish scopes even if two serialized values coincide.
func nativeDigest(scope string, value any) []byte {
	b, err := json.Marshal(value)
	if err != nil {
		return nil
	}
	h := sha256.New()
	h.Write([]byte("ultratel/m4/" + scope + "\x00"))
	h.Write(b)
	return h.Sum(nil)
}

func nativeID() string {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return ""
	}
	return hex.EncodeToString(b[:])
}

func nativeOnce(result sql.Result, err error) bool {
	if err != nil || result == nil {
		return false
	}
	n, err := result.RowsAffected()
	return err == nil && n == 1
}

func proofKind(op string) string {
	switch op {
	case "issueCallGrant", "revokeCallGrant", "reportMedia", "endCall", "leaveCallRoom", "signalCall":
		return "leg"
	case "declineCall":
		return "ring"
	}
	return "session"
}

type admissionKey struct {
	ticket devices.Ticket
	cmd    c.Command
}
type nativeRequest struct {
	ctx            context.Context
	ticket         devices.Ticket
	in             Input
	fresh          string
	proof, control []byte
	seat, epoch    uint64
	expires        time.Time
	// The writer checks these only under Ledger's serialized Resolve/Stage.
	original Snapshot
}

func (q *nativeRequest) live() bool {
	return q != nil && q.ctx != nil && q.ctx.Err() == nil && time.Now().Before(q.expires)
}

// Consume before returning access. Never repeat after an ambiguous commit.
func (q *nativeRequest) claim(ctx context.Context, tx *sql.Tx, deviceProof, control string) error {
	if !q.live() || maintenanceKind(q.in.Cmd.Kind) || deviceProof == "" {
		return c.Denied
	}
	q.proof = nativeDigest("device", deviceProof)
	kind := proofKind(q.in.Cmd.Kind)
	owner := nativeDigest("owner", q.ticket)
	var ref any
	if kind != "session" {
		if _, err := hex.DecodeString(control); len(control) != 64 || strings.ToLower(control) != control || err != nil {
			return c.Denied
		}
		q.control = nativeDigest("control", control)
		ref = q.control
		var end time.Time
		if tx.QueryRowContext(ctx, `UPDATE m4.call_control SET used_at=clock_timestamp()
 WHERE reference=$1 AND owner_digest=$2 AND call_id=$3 AND kind=$4 AND used_at IS NULL
 AND expires>clock_timestamp() RETURNING seat,epoch,expires`, ref, owner, q.in.Call, kind).Scan(&q.seat, &q.epoch, &end) != nil {
			return c.Denied
		}
		if kind == "leg" && (q.in.Seat != q.seat || q.in.Epoch != 0 && q.in.Epoch != q.epoch) || kind == "ring" && q.in.Revision != q.epoch {
			return c.Denied
		}
		if end.Before(q.expires) {
			q.expires = end
		}
	}
	if !q.live() || !nativeOnce(tx.ExecContext(ctx, `INSERT INTO m4.call_request
 (proof,owner_digest,command_digest,control,expires)
 SELECT $1,$2,$3,$4,$5 WHERE $5::timestamptz>clock_timestamp() ON CONFLICT DO NOTHING`,
		q.proof, owner, nativeDigest("command", q.in.Cmd), ref, q.expires)) {
		return c.Denied
	}
	return nil
}

func (q *nativeRequest) check(ctx context.Context, tx *sql.Tx, unused bool) error {
	if !q.live() {
		return c.Denied
	}
	var ref any
	if len(q.control) > 0 {
		ref = q.control
	}
	var ok bool
	if tx.QueryRowContext(ctx, `SELECT true FROM m4.call_request
 WHERE proof=$1 AND owner_digest=$2 AND command_digest=$3 AND control IS NOT DISTINCT FROM $4::bytea
 AND expires>clock_timestamp() AND (NOT $5::boolean OR (event IS NULL AND NOT EXISTS
 (SELECT FROM m4.operations WHERE actor=$10 AND generation=$11 AND operation_id=$12)))
 AND ($4::bytea IS NULL OR EXISTS(SELECT FROM m4.call_control c
 WHERE c.reference=$4 AND c.owner_digest=$2 AND c.call_id=$6 AND c.kind=$7 AND c.seat=$8 AND c.epoch=$9
 AND c.expires>clock_timestamp() AND c.used_at IS NOT NULL AND c.used_at<=clock_timestamp() FOR SHARE)) FOR SHARE`,
		q.proof, nativeDigest("owner", q.ticket), nativeDigest("command", q.in.Cmd), ref, unused, q.in.Call, proofKind(q.in.Cmd.Kind), q.seat, q.epoch, q.in.Cmd.Actor.ID, q.in.Cmd.Actor.Generation, q.in.Cmd.ID).Scan(&ok) != nil || !ok || !q.live() {
		return c.Denied
	}
	return nil
}

// A private one-use control authorizes only its original seat or invitation.
// An ordinary bearer cannot satisfy this path even when its chat is unlocked.
func (q *nativeRequest) authorize(s *Snapshot) error {
	a := s.Actor
	if !q.live() || a.Ticket != q.ticket || a.Key() != q.in.Cmd.Actor || !a.Registry.Current(a.Ticket) || !s.Directory.Live(a.Key()) {
		return c.Denied
	}
	x := s.Active[q.in.Call]
	switch proofKind(q.in.Cmd.Kind) {
	case "leg":
		l := x.Legs[a.Key()]
		if len(q.control) != 32 || q.seat != l.Link.Seat || q.epoch != l.Epoch || !x.Own(a) {
			return c.Denied
		}
		s.LegProof = true
	case "ring":
		if len(q.control) != 32 || q.epoch != x.Revision || !x.Invited(a, s.room(x.Room), s.Directory) {
			return c.Denied
		}
		s.RingProof = true
	default:
		return a.Authorize()
	}
	return nil
}

// A request may read its own result, including the synthetic state read used
// by DispatchCall. No ambient "last authenticated user" is shared by requests.
type nativeRequests struct {
	mu     sync.Mutex
	byKey  map[admissionKey]*nativeRequest
	writes map[c.Command]*nativeRequest
}

func (n *nativeRequests) register(q *nativeRequest, read c.Command) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if !q.live() {
		return c.Denied
	}
	if n.byKey == nil {
		n.byKey = make(map[admissionKey]*nativeRequest)
		n.writes = make(map[c.Command]*nativeRequest)
	}
	cmd := q.in.Cmd
	key := admissionKey{q.ticket, cmd}
	extra := admissionKey{q.ticket, read}
	if n.byKey[key] != nil || n.writes[cmd] != nil || read.Kind != "" && n.byKey[extra] != nil {
		return c.Stale
	}
	n.byKey[key] = q
	if read.Kind != "" {
		n.byKey[extra] = q
	}
	if cmd.ID != "" {
		n.writes[cmd] = q
	}
	context.AfterFunc(q.ctx, func() {
		n.mu.Lock()
		defer n.mu.Unlock()
		if n.byKey[key] == q {
			delete(n.byKey, key)
		}
		if n.byKey[extra] == q {
			delete(n.byKey, extra)
		}
		if n.writes[cmd] == q {
			delete(n.writes, cmd)
		}
	})
	return nil
}
func (n *nativeRequests) lookup(t devices.Ticket, cmd c.Command) *nativeRequest {
	n.mu.Lock()
	defer n.mu.Unlock()
	if t == (devices.Ticket{}) {
		return n.writes[cmd]
	}
	return n.byKey[admissionKey{t, cmd}]
}

// These commands belong to the private supervisor only. No route, header,
// bearer, user PIN or JSON value can mint a maintenance permit.
const (
	SweepCalls  = "sweepCalls"
	RetireCalls = "retireCalls"
	LostCall    = "lostCall"
)

func maintenanceKind(kind string) bool {
	return kind == SweepCalls || kind == RetireCalls || kind == LostCall
}

// CallControl is the immutable approval input. Snapshot binds all authoritative
// projections and state, Effects binds the complete replay, including ordered
// fences, erasures and every outbox recipient. The writer mark is captured
// under the primary lock before approval and checked again at commit.
type CallControl struct {
	Environment                                                    string
	PolicyRevision, WriterRevision, WriterSequence, ResultSequence uint64
	Snapshot, Effects                                              [32]byte
	Command                                                        c.Command
	At                                                             time.Time
	Retirement                                                     access.Receipt
	Offset                                                         uint64
	Lost                                                           rtc.Binding
	Epoch                                                          uint64
}

func (CallControl) MarshalJSON() ([]byte, error) { return nil, c.Denied }
func (*CallControl) UnmarshalJSON([]byte) error  { return c.Denied }

// A nonce is a stable, unique fingerprint of the authenticated supervisor
// event. Retries of the same event must reuse it. Only this domain-separated
// commitment may appear in the operation receipt.
func CallControlBinding(nonce [32]byte) string {
	if nonce == ([32]byte{}) {
		return ""
	}
	return hex.EncodeToString(nativeDigest("supervisor-event", nonce))
}

type CallControlGrant struct {
	Bound CallControl
	Nonce [32]byte
	Until time.Time
}

func (CallControlGrant) MarshalJSON() ([]byte, error) { return nil, c.Denied }
func (*CallControlGrant) UnmarshalJSON([]byte) error  { return c.Denied }

// Hold authenticates the original event independently and approves the
// entire immutable proposal. Check must match the original exact grant on
// each supplied primary transaction including the final staged transaction.
// The issuer holds the event against replacement until Release. No writes,
// network, reentry, ledger/transport locks or transaction completion here.
type CallControlPermit struct {
	Grant   CallControlGrant
	Check   func(context.Context, *sql.Tx, CallControlGrant) error
	Current func() bool
	Release func()
}
type HoldCallControl func(context.Context, *sql.Tx, CallControl) (CallControlPermit, error)

// Hash a fixed typed schema rather than gob map order or JSON string keys.
// Length framing, nil markers, exact key generations and ordered slices make
// field boundaries unambiguous. Structs follow declaration order. Only the
// two map key shapes in the protected snapshots are supported. Never follow
// capabilities, transport pointers, submitted grants or an interface value.
func controlDigest(domain string, value any) ([32]byte, error) {
	var sum [32]byte
	h := sha256.New()
	h.Write([]byte("ultratel/m4/approval/v1/" + domain + "\x00"))
	var buf [8]byte
	number := func(n uint64) { binary.BigEndian.PutUint64(buf[:], n); h.Write(buf[:]) }
	var write func(reflect.Value) bool
	write = func(v reflect.Value) bool {
		if !v.IsValid() {
			return false
		}
		h.Write([]byte{byte(v.Kind())})
		if v.Type() == reflect.TypeFor[time.Time]() {
			if !v.CanInterface() {
				return false
			}
			t := v.Interface().(time.Time)
			number(uint64(t.Unix()))
			number(uint64(t.Nanosecond()))
			return true
		}
		switch v.Kind() {
		case reflect.String:
			s := v.String()
			if !utf8.ValidString(s) {
				return false
			}
			number(uint64(len(s)))
			h.Write([]byte(s))
		case reflect.Int, reflect.Int64:
			number(uint64(v.Int()))
		case reflect.Uint8, reflect.Uint64:
			number(v.Uint())
		case reflect.Bool:
			if v.Bool() {
				number(1)
			} else {
				number(0)
			}
		case reflect.Struct:
			number(uint64(v.NumField()))
			for i := 0; i < v.NumField(); i++ {
				if !write(v.Field(i)) {
					return false
				}
			}
		case reflect.Map:
			if v.IsNil() {
				number(0)
				return true
			}
			number(1 + uint64(v.Len()))
			keys := v.MapKeys()
			switch key := v.Type().Key(); {
			case key.Kind() == reflect.String:
				slices.SortFunc(keys, func(a, b reflect.Value) int { return cmp.Compare(a.String(), b.String()) })
			case key == reflect.TypeFor[c.Key]():
				slices.SortFunc(keys, func(a, b reflect.Value) int { return compareControlKey(a.Interface().(c.Key), b.Interface().(c.Key)) })
			default:
				return false
			}
			for _, key := range keys {
				if !write(key) || !write(v.MapIndex(key)) {
					return false
				}
			}
		case reflect.Array, reflect.Slice:
			if v.Kind() == reflect.Slice && v.IsNil() {
				number(0)
				return true
			}
			number(1 + uint64(v.Len()))
			for i := 0; i < v.Len(); i++ {
				if !write(v.Index(i)) {
					return false
				}
			}
		case reflect.Pointer:
			return v.IsNil()
		default:
			return false
		}
		return true
	}
	if !write(reflect.ValueOf(value)) {
		return sum, c.Invalid
	}
	copy(sum[:], h.Sum(nil))
	if sum == ([32]byte{}) {
		return sum, c.Invalid
	}
	return sum, nil
}
func compareControlKey(a, b c.Key) int {
	if n := cmp.Compare(a.ID, b.ID); n != 0 {
		return n
	}
	return cmp.Compare(a.Generation, b.Generation)
}

// The ledger and both primary replays use the identical causal order.
// Every revoke precedes removal, every end precedes history and erasure.
func orderControl(d *Delta) error {
	phases := []string{"rtc.revoked", "room.removed", "call.silenced", "call.ringing", "call.ended", "call.history", "room.joined", "call.reconnecting", "room.changed", "call.updated", "call.historyRemoved"}
	for _, n := range d.Notices {
		if !n.To.Valid() || !validNoticeText(n.Call) || !validNoticeText(n.Room) || n.Revision == 0 || !slices.Contains(phases, n.Kind) {
			return c.Stale
		}
	}
	slices.SortFunc(d.Notices, func(a, b Notice) int {
		if n := cmp.Compare(slices.Index(phases, a.Kind), slices.Index(phases, b.Kind)); n != 0 {
			return n
		}
		if n := cmp.Compare(a.Call, b.Call); n != 0 {
			return n
		}
		if n := cmp.Compare(a.Room, b.Room); n != 0 {
			return n
		}
		if n := compareControlKey(a.To, b.To); n != 0 {
			return n
		}
		return cmp.Compare(a.Revision, b.Revision)
	})
	slices.SortFunc(d.Drop, func(a, b rtc.Fence) int {
		if n := cmp.Compare(a.Binding.Call, b.Binding.Call); n != 0 {
			return n
		}
		return compareControlKey(a.Binding.Who, b.Binding.Who)
	})
	slices.SortFunc(d.Tombs, func(a, b calls.Erasure) int {
		if n := cmp.Compare(a.Call, b.Call); n != 0 {
			return n
		}
		return compareControlKey(a.Viewer, b.Viewer)
	})
	return nil
}

// The parser and the private control adapter are the only sources of typed
// inputs. No caller slice or restart plan remains live across a callback.
func copyCallInput(in Input) Input {
	in.People = slices.Clone(in.People)
	in.IDs = slices.Clone(in.IDs)
	return in
}
func boundCallInput(in Input, cmd c.Command) bool {
	if in.Cmd != cmd || maintenanceKind(cmd.Kind) || cmd.ID == "" {
		return false
	}
	in.Cmd.ContentBinding = ""
	raw, err := json.Marshal(in)
	if err != nil {
		return false
	}
	digest := sha256.Sum256(raw)
	return cmd.ContentBinding == hex.EncodeToString(digest[:])
}
func freezeCallControl(plan *restart.Plan, lost *rtc.Binding) (*restart.Plan, *rtc.Binding) {
	if plan != nil {
		p := restart.Plan{Old: plan.Old, Receipt: plan.Receipt, Rotation: plan.Rotation}
		p.Registry.Owner.ID = plan.Registry.Owner.ID
		p.Registry.Owner.Generation = plan.Registry.Owner.Generation
		p.Registry.Owner.PinEpoch = plan.Registry.Owner.PinEpoch
		p.Ledger.Kind, p.Ledger.Account = plan.Ledger.Kind, plan.Ledger.Account
		p.Ledger.Generation, p.Ledger.Offset, p.Ledger.Through = plan.Ledger.Generation, plan.Ledger.Offset, plan.Ledger.Through
		plan = &p
	}
	if lost != nil {
		b := *lost
		lost = &b
	}
	return plan, lost
}

func copiedCalls(src map[string]calls.Call) map[string]calls.Call {
	dst := maps.Clone(src)
	for id, x := range dst {
		dst[id] = x.Copy()
	}
	return dst
}
func copiedHistory(src map[string]calls.Entry) map[string]calls.Entry {
	dst := maps.Clone(src)
	for id, x := range dst {
		x.Audience = maps.Clone(x.Audience)
		x.Joined = maps.Clone(x.Joined)
		x.Declined = maps.Clone(x.Declined)
		x.Hidden = maps.Clone(x.Hidden)
		dst[id] = x
	}
	return dst
}

// Construct a data-only value. A proposal never sees the transport or
// supervisor capabilities, the writer's maps, or its authority snapshot.
func detachedSnapshot(s Snapshot) Snapshot {
	out := Snapshot{Actor: s.Actor, Directory: s.Directory, Chats: maps.Clone(s.Chats), Groups: maps.Clone(s.Groups),
		Registry: maps.Clone(s.Registry), Active: copiedCalls(s.Active), Entries: copiedHistory(s.Entries), Labels: maps.Clone(s.Labels),
		Cap: s.Cap, Sequence: s.Sequence, FreshID: s.FreshID, Capabilities: s.Capabilities, Ready: s.Ready, LegProof: s.LegProof, RingProof: s.RingProof}
	out.Actor.Registry.Machines = maps.Clone(s.Actor.Registry.Machines)
	for k, r := range out.Registry {
		r.Machines = maps.Clone(r.Machines)
		out.Registry[k] = r
	}
	for id, r := range out.Chats {
		r.Members = maps.Clone(r.Members)
		out.Chats[id] = r
	}
	for id, g := range out.Groups {
		g.Members = maps.Clone(g.Members)
		g.Banned = maps.Clone(g.Banned)
		g.Pending = maps.Clone(g.Pending)
		g.Disabled = maps.Clone(g.Disabled)
		out.Groups[id] = g
	}
	out.Directory.Names = maps.Clone(s.Directory.Names)
	out.Directory.Reserved = maps.Clone(s.Directory.Reserved)
	out.Directory.People = maps.Clone(s.Directory.People)
	for k, p := range out.Directory.People {
		p.Blocks = maps.Clone(p.Blocks)
		p.Contacts = maps.Clone(p.Contacts)
		p.Rules = maps.Clone(p.Rules)
		for f, r := range p.Rules {
			r.Allow = maps.Clone(r.Allow)
			r.Deny = maps.Clone(r.Deny)
			p.Rules[f] = r
		}
		out.Directory.People[k] = p
	}
	return out
}

// Neither the callback nor an adapter may retain an alias into the state
// that the ledger publishes after a successful transaction.
func detachedDelta(d Delta) Delta {
	d.Calls = copiedCalls(d.Calls)
	d.Entries = copiedHistory(d.Entries)
	d.Drop = slices.Clone(d.Drop)
	d.Tombs = slices.Clone(d.Tombs)
	d.Notices = slices.Clone(d.Notices)
	d.Tracks = slices.Clone(d.Tracks)
	if d.Grant != nil {
		g := *d.Grant
		d.Grant = &g
	}
	if d.Sample != nil {
		v := *d.Sample
		d.Sample = &v
	}
	return d
}

func (l *Ledger) matchesCallState(s Snapshot, in Input) bool {
	if s.Sequence != l.seq {
		return false
	}
	for id, x := range s.Active {
		if !reflect.DeepEqual(l.active[id], x) {
			return false
		}
	}
	for id, x := range l.active {
		if _, busy := x.Legs[in.Cmd.Actor]; (busy || id == in.Call || id == in.Replace) && s.Active[id].ID != id {
			return false
		}
	}
	if in.Cmd.Kind == "deleteCallHistory" && !reflect.DeepEqual(s.Entries, l.entries) {
		return false
	}
	return s.FreshID == "" || l.active[s.FreshID].ID == "" && l.entries[s.FreshID].ID == ""
}

// A later replay may have different wall-clock stamps. It may never
// authorize a different recipient, erasure, seat fence or track set.
func sameImpact(want, got Delta) bool {
	return want.Sequence == got.Sequence && sameNotices(want.Notices, got.Notices) && sameItems(want.Tombs, got.Tombs) &&
		sameItems(want.Drop, got.Drop) && slices.Equal(want.Tracks, got.Tracks)
}
func sameEffects(want, got Delta) bool {
	return sameImpact(want, got) && reflect.DeepEqual(want.Calls, got.Calls) && reflect.DeepEqual(want.Entries, got.Entries) && reflect.DeepEqual(want.Sample, got.Sample)
}

// Transport-dependent operations arrive under Observation.WhileCurrent.
// Revalidate the SQL half here without acquiring an RT lock a second time.
func replayNative(s Snapshot, in Input) (Delta, error) {
	if in.Cmd.Kind != "reportMedia" && (in.Cmd.Kind != "signalCall" || in.Action != "connected") {
		return decide(s, in)
	}
	a := s.Actor
	x := s.Active[in.Call].Copy()
	l := x.Legs[a.Key()]
	d := newDelta(s.Sequence)
	if !s.Ready || !s.LegProof || !x.Own(a) || !valid(s, x) || l.Link.Seat != in.Seat {
		return d, c.Denied
	}
	auth := x.Authority(a, s.room(x.Room), s.Directory)
	g, err := rtc.AuthorizeRoom(a, auth, s.Capabilities)
	if err != nil {
		return d, err
	}
	if in.Cmd.Kind == "reportMedia" {
		if in.Epoch != l.Epoch {
			return d, c.Stale
		}
		sample, err := rtc.Report(g, a, auth, s.Capabilities, in.Metrics)
		if err != nil {
			return d, err
		}
		d.Sample = &sample
		d.emit(x, "rtc.quality", a.Key())
	} else {
		if err = x.Signal(a, in.Seat, in.Action); err != nil {
			return d, err
		}
		if err = d.save(s, x); err != nil {
			return d, err
		}
	}
	return d, nil
}
func sameItems[T comparable](a, b []T) bool {
	if len(a) != len(b) {
		return false
	}
	counts := make(map[T]int, len(a))
	for _, v := range a {
		counts[v]++
	}
	for _, v := range b {
		counts[v]--
		if counts[v] < 0 {
			return false
		}
	}
	return true
}

// Independent calls and viewers are traversed through Go maps. Preserve
// the causal sequence within each stream, including revoke before removal,
// silence before ring and end before history. Never persist a caller order.
func sameNotices(want, got []Notice) bool {
	if len(want) != len(got) {
		return false
	}
	type stream struct {
		call, room string
		viewer     c.Key
	}
	ordered := make(map[stream][]Notice, len(want))
	for _, n := range want {
		key := stream{n.Call, n.Room, n.To}
		ordered[key] = append(ordered[key], n)
	}
	for _, n := range got {
		key := stream{n.Call, n.Room, n.To}
		pending := ordered[key]
		if len(pending) == 0 || pending[0] != n {
			return false
		}
		ordered[key] = pending[1:]
	}
	return true
}

func barrier(ctx context.Context, tx *sql.Tx, f rtc.Fence) error {
	if f.Through == 0 || !f.Binding.Who.Valid() || !nativeOnce(tx.ExecContext(ctx, `INSERT INTO m4.call_barrier(binding,through_epoch)
 VALUES($1,$2) ON CONFLICT(binding) DO UPDATE SET through_epoch=GREATEST(m4.call_barrier.through_epoch,EXCLUDED.through_epoch)`,
		nativeDigest("barrier", f.Binding), f.Through)) {
		return c.Unavailable
	}
	return nil
}
func unfenced(ctx context.Context, tx *sql.Tx, l calls.Leg) bool {
	var ok bool
	return l.Epoch > 0 && tx.QueryRowContext(ctx, `SELECT NOT EXISTS(SELECT FROM m4.call_barrier WHERE binding=$1 AND through_epoch>=$2)`,
		nativeDigest("barrier", l.Link), l.Epoch).Scan(&ok) == nil && ok
}

// A later independently authenticated RT attachment can outlive HTTP. Only
// the original committed issue for this same login, seat and epoch qualifies.
func committedIssue(ctx context.Context, tx *sql.Tx, t devices.Ticket, cmd c.Command, x calls.Call) bool {
	if cmd.Kind != "issueCallGrant" || cmd.Resource != x.ID {
		return false
	}
	l := x.Legs[cmd.Actor]
	var ok bool
	return time.Now().Before(l.Lease) && unfenced(ctx, tx, l) && tx.QueryRowContext(ctx, `SELECT true FROM m4.operations o JOIN m4.call_event e ON e.event=o.event_id
 JOIN m4.call_request q ON q.proof=e.proof AND q.event=e.event
 JOIN m4.call_control l ON l.reference=q.control AND l.owner_digest=q.owner_digest
  AND l.kind='leg' AND l.call_id=e.subject AND l.seat=e.seat AND l.epoch=e.epoch
 WHERE (o.actor,o.generation,o.operation_id,o.kind,o.resource,o.binding)=($1,$2,$3,$4,$5,$6)
 AND q.owner_digest=$7 AND q.command_digest=$8 AND e.subject=$5 AND e.seat=$9 AND e.epoch=$10
 AND l.used_at IS NOT NULL AND l.used_at<=e.decided AND e.decided<q.expires AND q.expires<=l.expires
 AND clock_timestamp()<$11::timestamptz AND e.decided<=clock_timestamp() AND e.decided+interval '20 seconds'>clock_timestamp()
 FOR SHARE OF o,e,q,l`, cmd.Actor.ID, cmd.Actor.Generation, cmd.ID, cmd.Kind, cmd.Resource, cmd.ContentBinding,
		nativeDigest("owner", t), nativeDigest("command", cmd), l.Link.Seat, l.Epoch, l.Lease.UTC().Truncate(time.Microsecond)).Scan(&ok) == nil && ok && time.Now().Before(l.Lease)
}
