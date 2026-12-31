package m4flow

import (
	"context"
	"database/sql"
	"sync"
	"sync/atomic"
	"time"

	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
)

type nativeAccess struct {
	host            *NativeHost
	ledger          *Ledger
	q               *nativeRequest
	people          map[string]c.Key
	cursor          string
	through, before uint64
	read            atomic.Bool
	advanced        atomic.Bool
	publication     atomic.Pointer[resultPlan]
	limit           atomic.Pointer[accessLimit]
	transport       atomic.Pointer[transportWindow]
}

var _ CallAccess = (*nativeAccess)(nil)

// Publish the absolute SQL expiry and its conservative host deadline
// together. A zero deadline is terminal, including during registration.
type accessLimit struct {
	until, stop time.Time
}

// One synchronous observation per access. The context advertises the
// earliest initial deadline. If another SQL sample shortens it, notify
// even an adapter stalled before, inside or after the observation.
type transportWindow struct {
	mu     sync.Mutex
	cancel context.CancelFunc
	limit  time.Time
	timer  *time.Timer
	closed bool
}

func (w *transportWindow) shorten(t time.Time) {
	w.mu.Lock()
	if w.closed || !t.Before(w.limit) {
		w.mu.Unlock()
		return
	}
	if w.timer != nil {
		w.timer.Stop()
	}
	w.limit = t
	cut := w.cancel
	if d := time.Until(t); d > 0 {
		w.timer = time.AfterFunc(d, cut)
		w.mu.Unlock()
		return
	}
	w.mu.Unlock()
	cut()
}
func (w *transportWindow) close() {
	w.mu.Lock()
	w.closed = true
	if w.timer != nil {
		w.timer.Stop()
		w.timer = nil
	}
	w.mu.Unlock()
	// Every rejecting caller must observe cancellation before returning.
	// CancelFunc is idempotent, even during a concurrent timer callback.
	w.cancel()
}

func (a *nativeAccess) invalidate() {
	a.limit.Store(&accessLimit{})
	if w := a.transport.Load(); w != nil {
		w.close()
	}
}

func (*nativeAccess) MarshalJSON() ([]byte, error) { return nil, c.Denied }
func (a *nativeAccess) Ticket() devices.Ticket {
	if !a.live() {
		return devices.Ticket{}
	}
	// Dispatch and HTTP both sample Ticket after their final Current check.
	// Do not let that last supervisor observation revive a superseded issue.
	if p := a.publication.Load(); p != nil && !a.stillIssued(a.q.ctx, p) {
		return devices.Ticket{}
	}
	return a.q.ticket
}

// The SQL clock can lead the host wall clock. Charge the entire sample
// round trip against the remaining interval and keep the smallest monotonic
// deadline across all reads, the held callback and response serialization.
func (a *nativeAccess) timely() bool {
	lim := a.limit.Load()
	return lim == nil || time.Now().Before(lim.stop)
}
func (a *nativeAccess) sample(ctx context.Context, tx *sql.Tx, lower, until time.Time) (ok bool) {
	defer func() {
		if !ok {
			a.invalidate()
		}
	}()
	if ctx.Err() != nil || !a.timely() || until.IsZero() || until.After(a.q.expires) {
		return false
	}
	var db time.Time
	start := time.Now()
	if tx.QueryRowContext(ctx, "SELECT clock_timestamp()").Scan(&db) != nil || db.IsZero() ||
		db.Before(lower) || !db.Before(until) {
		return false
	}
	// A concurrent Current can read a newer SQL clock with the longer HTTP
	// expiry. Apply every observation to the shortest absolute expiry, even
	// when the new grant bound arrives after a slower sample was published.
	until = until.UTC()
	for {
		prior := a.limit.Load()
		if prior != nil {
			if prior.stop.IsZero() {
				return false
			}
			if prior.until.Before(until) {
				until = prior.until
			}
		}
		stop := start.Add(until.Sub(db))
		if prior != nil {
			// Rebase the previous monotonic deadline to the new SQL expiry.
			if bound := prior.stop.Add(until.Sub(prior.until)); bound.Before(stop) {
				stop = bound
			}
		}
		if !db.Before(until) || !time.Now().Before(stop) {
			return false
		}
		if a.limit.CompareAndSwap(prior, &accessLimit{until: until, stop: stop}) {
			break
		}
	}
	if window := a.transport.Load(); window != nil {
		window.shorten(a.limit.Load().stop)
	}
	return ctx.Err() == nil && a.q.live() && a.timely()
}

func (a *nativeAccess) live() bool {
	if a == nil {
		return false
	}
	if a.host != nil && a.ledger != nil && a.q.live() && a.timely() {
		r, q := a.host.rows, a.q
		if r.ledger.Load() == a.ledger && r.ready(q.ctx) && r.requests.lookup(q.ticket, q.in.Cmd) == q && r.ledger.Load() == a.ledger && q.live() && a.timely() {
			return true
		}
	}
	a.invalidate()
	return false
}

// Access checks stay valid after a successful leave/revoke. The admission
// remains request-scoped, while the old seat itself must no longer exist.
func (a *nativeAccess) Current() bool {
	if !a.live() {
		return false
	}
	if p := a.publication.Load(); p != nil {
		// A response may be superseded while it is encoded. Re-open durable
		// authority without calling the transport or retaining its handle.
		ctx, cancel := context.WithDeadline(a.q.ctx, p.until)
		defer cancel()
		if _, err := a.inspect(ctx, p, heldResult{}); err != nil {
			p.invalid.Store(true)
			return false
		}
		return a.stillIssued(ctx, p)
	}
	return a.current(a.q.ctx)
}
func (a *nativeAccess) current(ctx context.Context) bool {
	tx, err := a.host.rows.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		a.invalidate()
		return false
	}
	defer tx.Rollback()
	if !a.currentTx(ctx, tx) || !a.sample(ctx, tx, time.Time{}, a.q.expires) || tx.Commit() != nil || !a.live() {
		a.invalidate()
		return false
	}
	return true
}
func (a *nativeAccess) currentTx(ctx context.Context, tx *sql.Tx) bool {
	q, r := a.q, a.host.rows
	if q.check(ctx, tx, false) != nil {
		return false
	}
	kind := "nativeSession"
	if proofKind(q.in.Cmd.Kind) != "session" {
		kind = "nativeControl"
	}
	in := Input{Cmd: c.Command{Actor: q.in.Cmd.Actor, Kind: kind}}
	s, err := r.lock(ctx, tx, q.ticket, in, Snapshot{})
	if err != nil || s.Actor.Ticket != q.ticket || s.Actor.Key() != q.in.Cmd.Actor || s.Actor.At.IsZero() || !s.Actor.At.Before(q.expires) || !s.Actor.Registry.Current(q.ticket) || !s.Directory.Live(q.in.Cmd.Actor) || kind == "nativeSession" && s.Actor.Authorize() != nil {
		return false
	}
	if a.cursor != "" {
		var ok bool
		if tx.QueryRowContext(ctx, `SELECT true FROM m4.call_page WHERE reference=$1 AND owner_digest=$2
 AND through_seq=$3 AND before_seq=$4 AND expires>clock_timestamp() FOR SHARE`,
			nativeDigest("page", a.cursor), nativeDigest("owner", q.ticket), a.through, a.before).Scan(&ok) != nil || !ok {
			return false
		}
	}
	return a.live()
}

// Resolve only the immutable target set of the authenticated body. A second
// ParseCall in DispatchCall cannot introduce new accounts or page positions.
func (a *nativeAccess) lookup(tx *sql.Tx) func(string) (c.Key, error) {
	return func(id string) (c.Key, error) {
		var k c.Key
		if !callIdentifier(id) || tx.QueryRowContext(a.q.ctx, `SELECT id,generation FROM d1.accounts WHERE id=$1 AND status='active' FOR SHARE`, id).Scan(&k.ID, &k.Generation) != nil || k.ID != id || !k.Valid() {
			return c.Key{}, c.Denied
		}
		a.people[id] = k
		return k, nil
	}
}
func (a *nativeAccess) Resolve(id string) (c.Key, error) {
	if !a.live() {
		return c.Key{}, c.Denied
	}
	k, ok := a.people[id]
	if !ok || !k.Valid() {
		return c.Key{}, c.Denied
	}
	return k, nil
}
func (a *nativeAccess) page(tx *sql.Tx) func(string) (uint64, uint64, error) {
	return func(id string) (uint64, uint64, error) {
		var end time.Time
		if a.cursor != "" || len(id) != 64 || tx.QueryRowContext(a.q.ctx, `SELECT through_seq,before_seq,expires FROM m4.call_page
 WHERE reference=$1 AND owner_digest=$2 AND expires>clock_timestamp() FOR SHARE`,
			nativeDigest("page", id), nativeDigest("owner", a.q.ticket)).Scan(&a.through, &a.before, &end) != nil ||
			a.before == 0 || a.before > a.through || a.through > publicMaxInt {
			return 0, 0, c.Denied
		}
		// Bind both the durable claim and its second parse to the original
		// cursor deadline even if admission began just before expiration.
		if end.Before(a.q.expires) {
			a.q.expires = end
		}
		if !a.q.live() {
			return 0, 0, c.Denied
		}
		a.cursor = id
		return a.through, a.before, nil
	}
}
func (a *nativeAccess) Page(id string) (uint64, uint64, error) {
	if !a.live() || a.q.in.Cmd.Kind != "callHistory" || id == "" || a.cursor != id || a.q.in.Through != a.through || a.q.in.Before != a.before {
		return 0, 0, c.Denied
	}
	return a.through, a.before, nil
}

// Only mint the continuation the authorized immutable window actually
// produced. A numeric position supplied by a caller is not proof of paging.
func (a *nativeAccess) nextWindow(ctx context.Context, tx *sql.Tx, through, before uint64) bool {
	q := a.q
	var sequence uint64
	if tx.QueryRowContext(ctx, `SELECT sequence FROM m4.writer WHERE singleton FOR SHARE`).Scan(&sequence) != nil || through > sequence ||
		a.cursor == "" && (q.in.Before != 0 || q.in.Through != 0 || through != sequence) ||
		a.cursor != "" && (through != a.through || through != q.in.Through) {
		return false
	}
	s, err := a.host.rows.snapshot(ctx, tx, q.ticket, q.in, false)
	if err != nil || q.authorize(&s) != nil || !s.Actor.At.Before(q.expires) {
		return false
	}
	s.Sequence = through
	page, err := History(s, q.in.Before)
	return err == nil && page.Through == through && page.Next == before && len(page.Items) == 100 && page.Items[99].Seq == before
}

func (a *nativeAccess) Cursor(through, before uint64) (string, error) {
	if !a.live() || a.q.in.Cmd.Kind != "callHistory" || through == 0 || through > publicMaxInt || before == 0 || before > through ||
		a.cursor != "" && (through != a.through || before >= a.before) || !a.advanced.CompareAndSwap(false, true) {
		return "", c.Denied
	}
	ctx := a.q.ctx
	tx, err := a.host.rows.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return "", c.Unavailable
	}
	defer tx.Rollback()
	id := nativeID()
	if id == "" || !a.currentTx(ctx, tx) || !a.nextWindow(ctx, tx, through, before) || !nativeOnce(tx.ExecContext(ctx, `INSERT INTO m4.call_page
 (reference,owner_digest,through_seq,before_seq,expires)
 SELECT $1,$2,$3,$4,clock_timestamp()+interval '15 minutes'
 WHERE EXISTS(SELECT FROM m4.writer WHERE singleton AND sequence>=$3)`,
		nativeDigest("page", id), nativeDigest("owner", a.q.ticket), through, before)) || a.q.check(ctx, tx, false) != nil || !a.live() || !a.sample(ctx, tx, time.Time{}, a.q.expires) || tx.Commit() != nil || !a.Current() {
		return "", c.Unavailable
	}
	return id, nil
}
