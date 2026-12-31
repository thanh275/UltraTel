package m3flow

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"sync"
	"sync/atomic"
	"time"

	"ultratel.local/chat/internal/admin"
	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
)

// VerifyNoticeFinal authenticates the original N1 receipt under the
// independently pinned notice key. It cannot issue a notice or session.
type VerifyNoticeFinal func(admin.Event, string, time.Time, []byte) bool

// PrivateMessages borrows a single connected SQLBase. Its routes are
// assembled before the supervisor installs the domain. Nothing can read
// from the profile's pool until the exact same pool is attached.
type PrivateMessages struct {
	db       *sql.DB
	lifetime time.Duration
	verify   VerifyNoticeFinal
	base     atomic.Pointer[SQLBase]
	closed   atomic.Bool
	pending  sync.Map // inboxContinuation -> *inboxReceipt
}

func NewPrivateMessages(db *sql.DB, lifetime time.Duration, verify VerifyNoticeFinal) (*PrivateMessages, error) {
	if db == nil || lifetime <= 0 || lifetime%time.Microsecond != 0 || verify == nil {
		return nil, c.Invalid
	}
	return &PrivateMessages{db: db, lifetime: lifetime, verify: verify}, nil
}

func (v *PrivateMessages) Attach(ctx context.Context, base *SQLBase) error {
	if v == nil || v.closed.Load() || v.verify == nil || !base.active(ctx) || base.rooms.DB != v.db ||
		base.rooms.Environment != "staging" || !base.rooms.Configured() || !v.base.CompareAndSwap(nil, base) {
		return c.Unavailable
	}
	if !v.active(ctx, base) {
		v.Close()
		return c.Unavailable
	}
	return nil
}
func (v *PrivateMessages) Close() {
	v.closed.Store(true)
	v.base.Store(nil)
	v.pending.Range(func(k, value any) bool {
		if v.pending.CompareAndDelete(k, value) {
			value.(*inboxReceipt).stop()
		}
		return true
	})
}
func (v *PrivateMessages) active(ctx context.Context, base *SQLBase) bool {
	return v != nil && !v.closed.Load() && base != nil && v.base.Load() == base && base.active(ctx) && !v.closed.Load()
}

type inboxReceipt struct {
	token string
	stop  func()
}

// messageRead always belongs to the invoking transaction. No plaintext
// session, mutable directory or device registry crosses a persisted boundary.
type messageRead struct {
	*baseTx
	host    *PrivateMessages
	scope   [32]byte
	witness [3]uint64 // principal revision, device revision, issued account epoch
	until   time.Time
}

func (v *PrivateMessages) reader(ctx context.Context, tx *sql.Tx, a c.Actor) (*messageRead, error) {
	service := v.base.Load()
	if tx == nil || !v.active(ctx, service) {
		return nil, c.Denied
	}
	b, err := service.transaction(ctx, tx)
	if err != nil {
		return nil, err
	}
	if err = b.begin(a, "private-read"); err != nil {
		return nil, err
	}
	digest, err := readScopeHash(a.Ticket)
	if err != nil || len(digest) != 32 {
		return nil, c.Denied
	}
	// Snapshot the actual grant deadline under the same locks. A longer
	// configured continuation lifetime can never extend a session.
	var end time.Time
	var issued uint64
	t, k := a.Ticket, a.Key()
	session := sha256.Sum256([]byte(t.Session))
	const current = `SELECT d.valid_until,d.issued_epoch FROM authority.device d
 JOIN d1.accounts a ON a.id=d.account_id AND a.generation=d.generation AND a.epoch=d.issued_epoch
 JOIN authority.principal p ON (p.environment,p.account_id,p.generation,p.pin_epoch)=(d.environment,d.account_id,d.generation,d.pin_epoch)
 WHERE d.environment=$1 AND d.account_id=$2 AND d.generation=$3 AND d.device_id=$4
 AND d.device_epoch=$5 AND d.pin_epoch=$6 AND d.session_digest=$7 AND d.revision=$8 AND p.revision=$10
 AND a.status='active' AND d.unlocked AND NOT d.revoked AND NOT d.remote_locked
 AND (d.blocked_until IS NULL OR d.blocked_until<=$9) AND d.valid_until>clock_timestamp()
 AND NOT EXISTS (SELECT FROM authority.retired x WHERE (x.environment,x.account_id,x.generation)=(d.environment,d.account_id,d.generation))
 AND current_setting('transaction_isolation')='serializable' AND NOT pg_is_in_recovery() FOR SHARE OF d,a,p`
	if tx.QueryRowContext(ctx, current, service.rooms.Environment, k.ID, k.Generation, t.Scope.Device, t.Epoch, t.Scope.PinEpoch, session[:], a.Registry.Machines[t.Scope.Device].Revision, a.At, a.Registry.Owner.Revision).Scan(&end, &issued) != nil || issued == 0 ||
		!end.After(b.latest) || !v.active(ctx, service) {
		return nil, c.Denied
	}
	r := &messageRead{baseTx: b, host: v, scope: [32]byte(digest), until: end.UTC(), witness: [3]uint64{a.Registry.Owner.Revision, a.Registry.Machines[t.Scope.Device].Revision, issued}}
	r.capTime(a.At.Add(v.lifetime))
	return r, nil
}
func (r *messageRead) capTime(end time.Time) {
	if !end.IsZero() {
		r.until = earlierObjectTime(r.until, end.UTC().Truncate(time.Microsecond))
	}
}
func (r *messageRead) final() error {
	if !r.host.active(r.ctx, r.service) {
		return c.Denied
	}
	if err := r.terminal(r.until); err != nil {
		return err
	}
	if !r.host.active(r.ctx, r.service) || !time.Now().Before(r.until) {
		return c.Denied
	}
	return nil
}
func (v *PrivateMessages) within(ctx context.Context, t devices.Ticket, run func(*messageRead) error) error {
	base := v.base.Load()
	if !v.active(ctx, base) || !base.objects.Current(ctx, t) {
		return c.Denied
	}
	var until time.Time
	err := base.objects.within(ctx, t, func(tx *sql.Tx, a c.Actor) (time.Time, error) {
		r, e := v.reader(ctx, tx, a)
		if e != nil {
			return time.Time{}, e
		}
		if e = run(r); e != nil {
			return time.Time{}, e
		}
		if e = r.final(); e != nil {
			return time.Time{}, e
		}
		until = r.until
		return until, nil
	})
	if err != nil {
		return err
	}
	if !v.active(ctx, base) || !base.objects.Current(ctx, t) || !v.active(ctx, base) || !until.After(time.Now()) {
		return c.Denied
	}
	return nil
}
func messageDigest(value any) ([32]byte, error) {
	raw, err := json.Marshal(value)
	defer clear(raw)
	if err != nil {
		return [32]byte{}, c.Stale
	}
	return sha256.Sum256(raw), nil
}
