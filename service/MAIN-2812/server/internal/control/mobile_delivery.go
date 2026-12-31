package control

import (
	"context"
	"database/sql"
	"sync/atomic"
	"time"

	"ultratel.local/chat/internal/access"
	"ultratel.local/chat/internal/identity"
)

var _ MobileProvider = (*SQLMobileProvider)(nil)

const (
	mobileInitial uint32 = iota
	mobileResolving
	mobileResolved
	mobileHeld
	mobileReadSpent
)

type sqlMobileDelivery struct {
	provider SQLMobileProvider
	db       *sql.DB
	ctx      context.Context
	read     bool
	release  func()

	held, used, ready          atomic.Bool
	delivered, given           atomic.Bool
	released, finished, public atomic.Bool
}

// Count driver waits and commit time against the same primary clock used
// to authorize the protected result. Local clock skew can only shorten it.
type mobileClock struct {
	at, started, until time.Time
}

func (s mobileClock) live() bool {
	now := time.Now()
	return now.Before(s.until) && s.at.Add(now.Sub(s.started)).Before(s.until)
}

func mobileSample(ctx context.Context, tx *sql.Tx, since, until time.Time) (mobileClock, error) {
	s := mobileClock{started: time.Now(), until: until}
	at, err := pinClock(ctx, tx)
	s.at = at
	if err != nil || at.Before(since) || !s.live() {
		return mobileClock{}, identity.Expired
	}
	return s, nil
}

func (p *SQLMobileProvider) resolve(ctx context.Context, db *sql.DB, key string, read bool) (MobileBinding, error) {
	var zero MobileBinding
	if p == nil || db == nil || missingPINValue(ctx) || ctx.Err() != nil || !atomic.CompareAndSwapUint32(&p.phase, mobileInitial, mobileResolving) {
		return zero, identity.Denied
	}
	// Freeze issuer state before any callback. Only a separately admitted
	// read-only provider may recover NewSession from a sealed receipt.
	source := *p
	if key == "" || key != source.Grant.Operation || key != source.Binding.Input.Operation || source.Grant.Revalidate == nil ||
		source.Grant.Until.IsZero() || source.Grant.Action != "unlock" || source.Grant.Environment != "staging" ||
		source.ControlRevision == 0 || source.ControlRevision >= 9007199254740991 || source.Fence == nil ||
		read && (source.Acquire != nil || source.Apply != nil) ||
		!read && (source.Acquire == nil || source.Apply == nil || source.Journal.Seal == nil) {
		return zero, identity.Denied
	}
	b := source.Binding
	if read {
		tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
		if err != nil {
			return zero, identity.Unavailable
		}
		defer tx.Rollback()
		rec, _, now, err := source.committed(ctx, tx)
		if err != nil {
			return zero, err
		}
		b = rec.Receipt.Binding
		sample, err := mobileSample(ctx, tx, now, rec.Until)
		if err != nil || ctx.Err() != nil || tx.Commit() != nil || ctx.Err() != nil || !sample.live() {
			return zero, identity.Unavailable
		}
	}
	if !source.bound(b) || !durableMobileBinding(b) || ctx.Err() != nil {
		return zero, identity.Denied
	}
	source.Binding = b
	p.delivery = &sqlMobileDelivery{provider: source, db: db, ctx: ctx, read: read}
	atomic.StoreUint32(&p.phase, mobileResolved)
	return b, nil
}

func (p *SQLMobileProvider) Bind(ctx context.Context, db *sql.DB, key string) (MobileBinding, error) {
	return p.resolve(ctx, db, key, false)
}

func (p *SQLMobileProvider) ReadBinding(ctx context.Context, db *sql.DB, key string) (MobileBinding, error) {
	return p.resolve(ctx, db, key, true)
}

func (p *SQLMobileProvider) Hold(ctx context.Context, db *sql.DB, b MobileBinding) (MobileDelivery, MobileBinding, error) {
	if p == nil || !atomic.CompareAndSwapUint32(&p.phase, mobileResolved, mobileHeld) {
		return nil, MobileBinding{}, identity.Denied
	}
	d := p.delivery
	if !d.live(ctx, db, b) || !d.held.CompareAndSwap(false, true) {
		return nil, MobileBinding{}, identity.Denied
	}
	release, err := d.provider.Fence(ctx, b)
	if err != nil || release == nil || !d.live(ctx, db, b) {
		if release != nil {
			release()
		}
		return nil, MobileBinding{}, identity.Unavailable
	}
	d.release = release
	return d, b, nil
}

func (d *sqlMobileDelivery) live(ctx context.Context, db *sql.DB, b MobileBinding) bool {
	return d != nil && !d.released.Load() && !missingPINValue(ctx) && ctx.Err() == nil &&
		!missingPINValue(d.ctx) && d.ctx.Err() == nil && db == d.db && db != nil && b == d.provider.Binding
}

func (d *sqlMobileDelivery) Fresh(ctx context.Context, db *sql.DB, b MobileBinding) (MobileLedger, MobileBinding, identity.MailPIN, access.Verifier, error) {
	var zero identity.MailPIN
	if !d.live(ctx, db, b) || d.read || !d.used.CompareAndSwap(false, true) {
		return nil, MobileBinding{}, zero, nil, identity.Denied
	}
	l := &mobileLedger{source: d.provider, owner: d, db: db}
	pin, v, err := l.prepare(ctx, b)
	if err != nil || !d.live(ctx, db, b) {
		l.Close()
		if err == nil {
			err = identity.Unavailable
		}
		return nil, MobileBinding{}, zero, nil, err
	}
	return l, b, pin, v, nil
}

type mobileReadView struct{ MobileReadLedger }

func (d *sqlMobileDelivery) Read(ctx context.Context, db *sql.DB, b MobileBinding) (MobileReadLedger, MobileBinding, error) {
	if !d.live(ctx, db, b) || !d.read || !d.used.CompareAndSwap(false, true) {
		return nil, MobileBinding{}, identity.Denied
	}
	l := &mobileLedger{source: d.provider, owner: d, db: db}
	if _, _, err := l.Live(ctx, b); err != nil {
		l.Close()
		return nil, MobileBinding{}, err
	}
	d.ready.Store(true)
	return mobileReadView{l}, b, nil
}

// Give releases no session material. Only the authenticated EntryLease
// can read the journal's public reply after this synchronous final check.
func (d *sqlMobileDelivery) Give(ctx context.Context, b MobileBinding, r Result) error {
	if d == nil || !d.live(ctx, d.db, b) || !d.ready.Load() || !d.delivered.CompareAndSwap(false, true) || !mailResult(r, b.Input) {
		return identity.Denied
	}
	want := copyPINResult(r)
	tx, err := d.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return identity.Unavailable
	}
	defer tx.Rollback()
	rec, _, now, err := d.provider.committed(ctx, tx)
	if err != nil {
		return err
	}
	if rec.Receipt.Binding != b || !sameMailResult(rec.Receipt.Reply, want) {
		return identity.Stale
	}
	sample, err := mobileSample(ctx, tx, now, rec.Until)
	if err != nil || !d.live(ctx, d.db, b) || tx.Commit() != nil || !sample.live() || !d.live(ctx, d.db, b) {
		return identity.Unavailable
	}
	d.given.Store(true)
	return nil
}

func (d *sqlMobileDelivery) Release() {
	if d != nil && d.released.CompareAndSwap(false, true) && d.release != nil {
		d.release()
		d.finished.Store(true)
	}
}

// ReadControl is the one-shot public read for the enclosing signed entry
// lease after MobileAccess.Run or Reconcile. Keep its independent issuer
// fence through handoff. The private mobile deadline can be shorter than
// either the installation grant or the public timed response.
func (p *SQLMobileProvider) ReadControl(ctx context.Context, db *sql.DB) (map[string]any, error) {
	if p == nil || !atomic.CompareAndSwapUint32(&p.phase, mobileHeld, mobileReadSpent) || missingPINValue(ctx) || ctx.Err() != nil {
		return nil, identity.Denied
	}
	d := p.delivery
	if d == nil || db == nil || db != d.db || !d.given.Load() || !d.finished.Load() ||
		!d.public.CompareAndSwap(false, true) || d.ctx.Err() != nil {
		return nil, identity.Denied
	}
	// The MobileDelivery fence was surrendered by Release as required.
	// The signed issuer stays held across both phases. Enter a distinct
	// read-only fence for the same binding before observing any data.
	// Cancellation or revocation in the gap cannot release a prior result.
	source := d.provider
	release, err := source.Fence(ctx, source.Binding)
	if err != nil || release == nil || ctx.Err() != nil || d.ctx.Err() != nil {
		if release != nil {
			release()
		}
		return nil, identity.Unavailable
	}
	g := source.Grant
	var sample mobileClock
	// committed uses the original immutable grant, avoiding any recursive
	// call to this additional receipt revalidator.
	g.Revalidate = func(call context.Context, tx *sql.Tx) error {
		rec, _, now, err := source.committed(call, tx)
		if err != nil {
			return err
		}
		if rec.Receipt.Binding != source.Binding || d.ctx.Err() != nil {
			return identity.Stale
		}
		sample, err = mobileSample(call, tx, now, rec.Until)
		return err
	}
	reply, err := func() (map[string]any, error) {
		defer release()
		return g.ReadControl(ctx, db, source.ControlRevision)
	}()
	if err != nil {
		return nil, err
	}
	if ctx.Err() != nil || d.ctx.Err() != nil || !sample.live() {
		return nil, identity.Expired
	}
	return reply, nil
}
