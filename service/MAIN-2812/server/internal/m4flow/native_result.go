package m4flow

import (
	"bytes"
	"context"
	"database/sql"
	"slices"
	"strings"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"ultratel.local/chat/internal/calls"
	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
	"ultratel.local/chat/internal/rooms"
	"ultratel.local/chat/internal/rtc"
)

// The selector commits to the entire issued grant, including its lifetime,
// without handing the publisher's private session to a different adapter.
type PublisherSeat struct {
	Who         c.Key
	Seat, Epoch uint64
	issued      [32]byte
}

func (p PublisherSeat) Matches(g rtc.Grant) bool {
	return p.Seat != 0 && p.Epoch != 0 && p.Who == g.Binding.Who && p.Epoch == g.Epoch && p.Seat == g.Binding.Seat &&
		g.Camera && bytes.Equal(p.issued[:], nativeDigest("installed-publisher", g))
}

// HoldInstalled pins the actual authenticated installation, and for tracks
// the requested publishers, across exactly one synchronous callback. Match
// each publisher via Matches. Omit unavailable tracks, never substitute a
// different installation. Only issueCallGrant gets an opaque disposable
// rendezvous handle. Never pass credentials or call the Ledger here.
// Watch ctx.Done even if Deadline is later. Release all pins on cancellation
// or callback failure and always finish releasing them before returning.
type HoldInstalled func(ctx context.Context, binding rtc.Binding, epoch uint64, receipt c.Receipt, publishers []PublisherSeat,
	use func(installed rtc.Grant, handle string, visible map[c.Key]rtc.Grant) error) error

var _ CallResult = (*nativeAccess)(nil)

type installedResult struct {
	grant   LiveGrant
	quality LiveQuality
	tracks  LiveTracks
}

type pinnedIssue struct {
	issuedGrant
	receipt c.Receipt
}
type resultPlan struct {
	receipt  c.Receipt
	original Delta
	owner    pinnedIssue
	sources  map[c.Key]pinnedIssue
	seats    []PublisherSeat
	until    time.Time
	invalid  atomic.Bool
}

// Called only with Ledger.mu. A missing or expired publisher may legitimately
// have no installed grant. A malformed or substituted issuer is never absence.
func latestIssue(l *Ledger, original, current calls.Call, k c.Key, at, now time.Time) (pinnedIssue, bool) {
	var none pinnedIssue
	leg, found := original.Legs[k]
	if !found || current.Legs[k] != leg || leg.Link.Who != k || leg.Link.Call != original.ID || leg.Link.Room != original.Room ||
		leg.Link.Seat == 0 || leg.Epoch < leg.Link.Seat || !now.Before(leg.Lease) {
		return none, false
	}
	value, found := l.issued[leg.Link]
	if !found {
		return none, true
	}
	cmd := value.operation
	rec, ok := l.seen[opKey{k, cmd.ID}]
	if !ok || cmd.Kind != "issueCallGrant" || cmd.ID == "" || cmd.Actor != k || cmd.Resource != original.ID ||
		rec.Receipt.Command != cmd || rec.Receipt.Subject != original.ID || rec.Receipt.EventID == "" || rec.Receipt.Revision == 0 ||
		rec.Session != leg.Link.Session || rec.Device != leg.Link.Device || value.Binding != leg.Link ||
		value.Epoch > leg.Epoch || !value.Issued.Equal(rec.Receipt.At) || value.Issued.After(at) || !value.Issued.Before(value.Until) {
		return none, false
	}
	if value.Epoch < leg.Epoch || !now.Before(value.Until) {
		return none, true
	}
	return pinnedIssue{value, rec.Receipt}, true
}

// Pin the exact command and installed value under the same serialization as
// Ledger.commit. Permit can renew a binding without changing the seat or epoch.
// No SQL, supervisor, transport or other provider call while holding this lock.
// The first pass builds the plan. Subsequent passes only compare immutable data.
func (a *nativeAccess) issuers(p *resultPlan, initial bool) bool {
	l, q, r := a.ledger, a.q, a.host.rows
	l.mu.Lock()
	defer l.mu.Unlock()
	store, rows := l.nativeSource()
	if rows != r || store == nil || store.failed || store.db != r.db || r.ledger.Load() != l {
		return false
	}
	in, t := q.in, q.ticket
	cmd := in.Cmd
	saved, ok := l.seen[opKey{cmd.Actor, cmd.ID}]
	if !ok || saved.Receipt != p.receipt || saved.Session != t.Session || saved.Device != t.Scope.Device ||
		q.original.Actor.Ticket != t || !p.receipt.At.Equal(q.original.Actor.At) || p.receipt.At.IsZero() {
		return false
	}
	old, live := q.original.Active[in.Call], l.active[in.Call]
	if !live.Live() || old.ID != in.Call || live.ID != old.ID || live.Room != old.Room || live.Group != old.Group ||
		live.Mode != old.Mode || cmd.Kind == "roomTracks" && old.Revision != live.Revision {
		return false
	}
	if initial {
		// These three reconstructions are pure. reportMedia uses replayNative's
		// recorded sample logic and never asks the transport for another observation.
		want, err := replayNative(q.original, in)
		if err != nil {
			return false
		}
		p.original = want
		p.sources = make(map[c.Key]pinnedIssue)
	}
	now := time.Now()
	owner, ok := latestIssue(l, old, live, cmd.Actor, p.receipt.At, now)
	if !ok || owner.Binding.Device != t.Scope.Device || owner.Binding.Session != t.Session || owner.Binding.Generation != t.Scope.PinEpoch ||
		owner.Epoch == 0 || cmd.Kind == "issueCallGrant" && (owner.receipt != p.receipt || p.original.Grant == nil || *p.original.Grant != owner.Grant) {
		return false
	}
	if initial {
		p.owner = owner
		p.until = owner.Until
		if q.expires.Before(p.until) {
			p.until = q.expires
		}
	} else if p.owner != owner {
		return false
	}
	for _, k := range p.original.Tracks {
		source, ok := latestIssue(l, old, live, k, p.receipt.At, now)
		if !ok || k == cmd.Actor || !old.Legs[k].Camera {
			return false
		}
		if !initial {
			if source != p.sources[k] {
				return false
			}
			continue
		}
		if source.Epoch == 0 {
			continue
		}
		digest := nativeDigest("installed-publisher", source.Grant)
		if !source.Camera || len(digest) != 32 {
			return false
		}
		p.sources[k] = source
		p.seats = append(p.seats, PublisherSeat{Who: k, Seat: source.Binding.Seat, Epoch: source.Epoch, issued: [32]byte(digest)})
		if source.Until.Before(p.until) {
			p.until = source.Until
		}
	}
	return r.ledger.Load() == l && time.Now().Before(p.until)
}

// Called outside the observation and after all SQL locks have been released.
// Never re-enter a provider after the final issuer comparison.
func (a *nativeAccess) stillIssued(ctx context.Context, p *resultPlan) bool {
	r := a.host.rows
	if p.invalid.Load() || ctx.Err() != nil || !a.issuers(p, false) || r.life.Err() != nil || ctx.Err() != nil || !a.q.live() ||
		r.ledger.Load() != a.ledger || !time.Now().Before(p.until) || !a.timely() || p.invalid.Load() {
		p.invalid.Store(true)
		return false
	}
	return true
}

// Re-read the actual issuing command, not just any grant for this account.
// The leg's login and PIN generation are pinned in memory. A chat relock can
// advance its device epoch, so use the original control's authenticated owner
// for this historical issuance, not an invented present-day issue ticket.
func (p pinnedIssue) committed(ctx context.Context, tx *sql.Tx) bool {
	cmd, g, rec := p.operation, p.Grant, p.receipt
	var ok bool
	return tx.QueryRowContext(ctx, `SELECT true FROM m4.operations o
 JOIN m4.call_event e ON e.event=o.event_id
 JOIN m4.call_request q ON q.proof=e.proof AND q.event=e.event
 JOIN m4.call_control c ON c.reference=q.control AND c.owner_digest=q.owner_digest
 AND c.kind='leg' AND c.call_id=e.subject AND c.seat=e.seat AND c.epoch=e.epoch
 WHERE (o.actor,o.generation,o.operation_id,o.kind,o.resource,o.binding)=($1,$2,$3,'issueCallGrant',$4,$5)
 AND e.event=$6 AND e.subject=$4 AND e.revision=$7 AND e.decided=$8 AND o.sequence=$9
 AND e.seat=$10 AND e.epoch=$11 AND q.command_digest=$12 AND e.result_digest=$13
 AND c.used_at IS NOT NULL AND c.used_at<=e.decided AND e.decided<q.expires AND q.expires<=c.expires
 AND e.decided<=clock_timestamp() AND clock_timestamp()<$14::timestamptz
 FOR SHARE OF o,e,q,c`, cmd.Actor.ID, cmd.Actor.Generation, cmd.ID, cmd.Resource, cmd.ContentBinding, rec.EventID, rec.Revision,
		g.Issued, rec.Seq, g.Binding.Seat, g.Epoch, nativeDigest("command", cmd), nativeResultDigest(Delta{}), g.Until).Scan(&ok) == nil && ok
}

type heldResult struct {
	handle  string
	visible map[c.Key]bool
}

func (a *nativeAccess) publisher(ctx context.Context, tx *sql.Tx, s Snapshot, k c.Key, source pinnedIssue) bool {
	q := a.q
	x := s.Active[q.in.Call]
	old, was := q.original.Active[q.in.Call].Legs[k]
	leg, ok := x.Legs[k]
	if !was || !ok || leg != old || k == q.in.Cmd.Actor || leg.Link.Who != k || leg.Link.Call != q.in.Call || leg.Link.Room != x.Room ||
		!leg.Camera || !leg.Connected || leg.Recovering || !leg.Lost.IsZero() || !time.Now().Before(leg.Lease) ||
		!leg.Link.Current(s.Registry[k], s.Actor.At) || !unfenced(ctx, tx, leg) {
		return false
	}
	reg := s.Registry[k]
	device := reg.Machines[leg.Link.Device]
	actor := c.Actor{Registry: reg, At: s.Actor.At, Ticket: devices.Ticket{Scope: reg.Scope(device.ID), Session: device.Session, Epoch: device.Epoch}}
	auth := x.Authority(actor, s.room(x.Room), s.Directory)
	allowed, err := rtc.AuthorizeRoom(actor, auth, s.Capabilities)
	if err != nil || !allowed.Camera || allowed.Binding != leg.Link || allowed.Epoch != leg.Epoch {
		return false
	}
	if source.Epoch == 0 {
		return true
	}
	return source.Camera && source.Grant.Validate(actor, auth, s.Capabilities) == nil && source.committed(ctx, tx)
}

// All three passes use the same locked primary reconstruction. Preflight
// cannot expose any public handle. The other two see only the private value
// copies made inside the single observation, never a provider-owned map.
func (a *nativeAccess) inspect(ctx context.Context, p *resultPlan, held heldResult) (installedResult, error) {
	var none, out installedResult
	if p.invalid.Load() || ctx.Err() != nil || !a.live() || !time.Now().Before(p.until) {
		return none, c.Denied
	}
	q, r := a.q, a.host.rows
	in, receipt := q.in, p.receipt
	cmd, g := in.Cmd, p.owner.Grant
	b := g.Binding
	tx, err := r.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return none, c.Unavailable
	}
	defer tx.Rollback()
	// Reject the hold before any potentially blocking rollback, including
	// a failed receipt, authority, timestamp or publisher check.
	checked := false
	defer func() {
		if !checked {
			p.invalid.Store(true)
			a.invalidate()
		}
	}()
	if q.check(ctx, tx, false) != nil {
		return none, c.Denied
	}
	var digest []byte
	if tx.QueryRowContext(ctx, `SELECT e.result_digest FROM m4.operations o
 JOIN m4.call_event e ON e.event=o.event_id
 JOIN m4.call_request q ON q.proof=e.proof AND q.event=e.event
 WHERE (o.actor,o.generation,o.operation_id,o.kind,o.resource,o.binding)=($1,$2,$3,$4,$5,$6)
 AND e.event=$7 AND e.proof=$8 AND e.subject=$5 AND e.revision=$9 AND e.decided=$10
 AND o.sequence=$11 AND e.seat=$12 AND e.epoch=$13 AND q.owner_digest=$14
 AND q.command_digest=$15 AND q.expires>clock_timestamp() AND q.expires=$16 FOR SHARE OF o,e,q`,
		cmd.Actor.ID, cmd.Actor.Generation, cmd.ID, cmd.Kind, cmd.Resource, cmd.ContentBinding,
		receipt.EventID, q.proof, receipt.Revision, receipt.At, receipt.Seq, b.Seat, g.Epoch,
		nativeDigest("owner", q.ticket), nativeDigest("command", cmd), q.expires).Scan(&digest) != nil ||
		!bytes.Equal(digest, nativeResultDigest(p.original)) {
		return none, c.Stale
	}
	s, err := r.snapshot(ctx, tx, q.ticket, in, false)
	x := s.Active[in.Call]
	l := x.Legs[b.Who]
	if err != nil || s.Actor.At.Before(receipt.At) || q.authorize(&s) != nil || !valid(s, x) || !s.Ready || !x.Own(s.Actor) ||
		l != q.original.Active[in.Call].Legs[b.Who] || l.Link != b || l.Epoch != g.Epoch || !unfenced(ctx, tx, l) {
		return none, c.Denied
	}
	auth := x.Authority(s.Actor, s.room(x.Room), s.Directory)
	if g.Validate(s.Actor, auth, s.Capabilities) != nil || !p.owner.committed(ctx, tx) {
		return none, c.Denied
	}
	switch cmd.Kind {
	case "issueCallGrant":
		if in.Seat != b.Seat || !committedIssue(ctx, tx, q.ticket, cmd, x) {
			return none, c.Stale
		}
		out.grant = LiveGrant{Call: b.Call, Seat: b.Seat, Epoch: g.Epoch, Until: g.Until, Route: g.Route, Handle: held.handle, Mic: g.Mic, Camera: g.Camera}
	case "reportMedia":
		actor := s.Actor
		actor.At = receipt.At
		sample, err := rtc.Report(g, actor, auth, s.Capabilities, in.Metrics)
		if err != nil || in.Seat != b.Seat || in.Epoch != g.Epoch || p.original.Sample == nil || sample != *p.original.Sample {
			return none, c.Denied
		}
		out.quality = LiveQuality{Call: b.Call, Seat: b.Seat, Epoch: g.Epoch, Height: sample.Quality.Height, Weak: sample.Quality.Weak}
	case "roomTracks":
		visible, err := rooms.Tracks(x, s.Actor, s.Groups[x.Room], in.Revision, in.People)
		if err != nil || !slices.Equal(visible, p.original.Tracks) {
			return none, c.Stale
		}
		out.tracks.Call = b.Call
		for _, k := range visible {
			source := p.sources[k]
			if !a.publisher(ctx, tx, s, k, source) {
				return none, c.Stale
			}
			if held.visible[k] && source.Epoch != 0 {
				out.tracks.Visible = append(out.tracks.Visible, k)
			}
		}
		if len(held.visible) != len(out.tracks.Visible) {
			return none, c.Stale
		}
	default:
		return none, c.Invalid
	}
	if !a.live() || !time.Now().Before(p.until) || q.check(ctx, tx, false) != nil ||
		!a.sample(ctx, tx, s.Actor.At, p.until) || tx.Commit() != nil ||
		!a.live() || !time.Now().Before(p.until) {
		return none, c.Stale
	}
	checked = true
	return out, nil
}

func (q *nativeRequest) handleAllowed(handle string) bool {
	if q.in.Cmd.Kind != "issueCallGrant" {
		return handle == ""
	}
	return handle != "" && handle != q.ticket.Session && strings.TrimSpace(handle) == handle && utf8.ValidString(handle) &&
		utf8.RuneCountInString(handle) <= 4096 && strings.IndexFunc(handle, unicode.IsControl) < 0 &&
		!bytes.Equal(q.proof, nativeDigest("device", handle)) && !bytes.Equal(q.control, nativeDigest("control", handle))
}

func (a *nativeAccess) result(kind string, receipt c.Receipt) (installedResult, error) {
	var none, out installedResult
	if !a.live() || !a.read.CompareAndSwap(false, true) {
		return none, c.Denied
	}
	q := a.q
	in := q.in
	if in.Cmd.Kind != kind || receipt.Command != in.Cmd || receipt.Subject != in.Call || receipt.EventID == "" ||
		receipt.At.IsZero() || receipt.Revision == 0 || !a.Current() {
		return none, c.Stale
	}
	p := resultPlan{receipt: receipt}
	if !a.issuers(&p, true) {
		return none, c.Stale
	}
	ctx, cancel := context.WithDeadline(q.ctx, p.until)
	defer cancel()
	if _, err := a.inspect(ctx, &p, heldResult{}); err != nil {
		return none, err
	}
	limit := a.limit.Load()
	if limit == nil || !time.Now().Before(limit.stop) {
		return none, c.Stale
	}
	// Bound the transport itself, not just checks performed on its return.
	observedCtx, stop := context.WithDeadline(ctx, limit.stop)
	window := &transportWindow{cancel: stop, limit: limit.stop}
	if !a.transport.CompareAndSwap(nil, window) {
		stop()
		return none, c.Denied
	}
	defer func() { window.close(); a.transport.CompareAndSwap(window, nil) }()
	// Pair registration with both the sample CAS and terminal invalidation.
	// Either their publisher sees this window or this reload sees its limit.
	window.shorten(a.limit.Load().stop)
	ctx = observedCtx
	// Never take the ledger lock in the callback. The issuer snapshots
	// immediately before and after observation are independent of SQL locks.
	const (
		started, complete, rejected, closed = 1, 2, 3, 4
	)
	var phase atomic.Uint32
	var held heldResult
	selectors := slices.Clone(p.seats)
	// The adapter's context ends with this hold. Post-release SQL checks
	// continue on the parent, still bounded by the same shrinking window.
	holdCtx, release := context.WithCancel(ctx)
	defer release()
	if !a.live() || !a.stillIssued(holdCtx, &p) {
		return none, c.Stale
	}
	err := a.host.hold(holdCtx, p.owner.Binding, p.owner.Epoch, receipt, selectors, func(g rtc.Grant, handle string, publishers map[c.Key]rtc.Grant) error {
		accepted := false
		defer func() {
			if !accepted {
				p.invalid.Store(true)
				phase.Store(rejected)
				a.invalidate()
			}
		}()
		if !phase.CompareAndSwap(0, started) {
			return c.Denied
		}
		if !a.live() || holdCtx.Err() != nil || g != p.owner.Grant || !q.handleAllowed(handle) ||
			len(publishers) > len(p.seats) || !time.Now().Before(p.until) {
			return c.Denied
		}
		// Only retain the immutable membership subset. A foreign or substituted
		// grant cannot be laundered as an unavailable publisher.
		observed := heldResult{handle: handle, visible: make(map[c.Key]bool)}
		for _, seat := range p.seats {
			if got, ok := publishers[seat.Who]; ok {
				if !seat.Matches(got) || got != p.sources[seat.Who].Grant {
					return c.Denied
				}
				observed.visible[seat.Who] = true
			}
		}
		if len(observed.visible) != len(publishers) {
			return c.Denied
		}
		candidate, err := a.inspect(holdCtx, &p, observed)
		if err != nil {
			return err
		}
		held, out = observed, candidate
		if holdCtx.Err() != nil || !a.timely() || p.invalid.Load() || !phase.CompareAndSwap(started, complete) {
			return c.Denied
		}
		accepted = true
		return nil
	})
	accepted := phase.Swap(closed) == complete
	release()
	if err != nil || !accepted || ctx.Err() != nil || p.invalid.Load() || !a.live() || !a.current(ctx) {
		p.invalid.Store(true)
		a.invalidate()
		return none, c.Denied
	}
	fresh, err := a.inspect(ctx, &p, held)
	if err != nil || fresh.grant != out.grant || fresh.quality != out.quality || fresh.tracks.Call != out.tracks.Call ||
		!slices.Equal(fresh.tracks.Visible, out.tracks.Visible) || !a.live() || !a.stillIssued(ctx, &p) ||
		phase.Load() != closed || !a.publication.CompareAndSwap(nil, &p) || p.invalid.Load() || !a.timely() {
		return none, c.Stale
	}
	return fresh, nil
}
func (a *nativeAccess) InstalledGrant(receipt c.Receipt) (LiveGrant, error) {
	v, err := a.result("issueCallGrant", receipt)
	return v.grant, err
}
func (a *nativeAccess) CurrentQuality(receipt c.Receipt) (LiveQuality, error) {
	v, err := a.result("reportMedia", receipt)
	return v.quality, err
}
func (a *nativeAccess) AuthorizedTracks(receipt c.Receipt) (LiveTracks, error) {
	v, err := a.result("roomTracks", receipt)
	return v.tracks, err
}
