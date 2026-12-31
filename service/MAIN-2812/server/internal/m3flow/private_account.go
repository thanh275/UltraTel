package m3flow

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"sync"
	"sync/atomic"
	"time"

	"ultratel.local/chat/internal/alerts"
	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
	p "ultratel.local/chat/internal/profile"
)

// AccountAuthority is supplied once by the signed staging host. The session
// is already authenticated. Every mutation re-locks its current authority.
type AccountAuthority struct {
	DB      *sql.DB
	Current func() bool
	// Held must consult the signed host's local session fence for this
	// exact ticket, including lock, revocation, both epochs and deadline.
	// No I/O or acquisition of SQL locks inside ProfileLookup.
	Held func(devices.Ticket) bool
	// Verify is the same signed, local OS verifier used by TargetRows.
	// Only a pending delivery may consult it. Device retirement is offline.
	Verify   alerts.VerifyHandle
	Actor    LockSession
	People   p.DirectoryVault
	Registry devices.RegistryVault
	Media    PrivateMedia
}

// PrivateAccount is inert before Start and permanently inert after Close.
// No operation retains an SQL transaction or request actor on this object.
type PrivateAccount struct {
	started, closed atomic.Bool
	run             atomic.Pointer[accountRun]
}
type accountRun struct {
	AccountAuthority
	life  context.Context
	owner *PrivateAccount
	mu    sync.RWMutex
	refs  map[[32]byte]privateReference
}

func (*PrivateAccount) MarshalJSON() ([]byte, error) { return nil, c.Unavailable }
func (s *PrivateAccount) Start(ctx context.Context, v AccountAuthority) error {
	if s == nil || nilDeviceInput(ctx) || ctx.Err() != nil || !s.started.CompareAndSwap(false, true) ||
		s.closed.Load() || v.DB == nil || v.Current == nil || v.Held == nil || v.Verify == nil || v.Actor == nil || v.Media == nil ||
		v.People.Environment != "staging" || v.Registry.Environment != "staging" ||
		v.People.Seal == nil || v.People.Open == nil || v.People.PhoneIndex == nil || v.People.QRIndex == nil ||
		v.Registry.Seal == nil || v.Registry.Open == nil || !v.Current() {
		return c.Unavailable
	}
	b := &accountRun{AccountAuthority: v, life: ctx, owner: s, refs: make(map[[32]byte]privateReference)}
	if b.restore(ctx) != nil || !v.Current() || ctx.Err() != nil || s.closed.Load() {
		return c.Unavailable
	}
	s.run.Store(b)
	if !b.live(ctx) {
		s.Close()
		return c.Unavailable
	}
	return nil
}
func (s *PrivateAccount) Close() {
	if s == nil {
		return
	}
	s.closed.Store(true)
	if b := s.run.Swap(nil); b != nil {
		b.mu.Lock()
		clear(b.refs)
		b.mu.Unlock()
	}
}

// Only the captured channels and owner atomics are inspected after
// callbacks. Err on one context may synchronously cancel the other.
func (b *accountRun) alive(ctx context.Context, t *devices.Ticket) bool {
	if b == nil || nilDeviceInput(ctx) || b.owner.closed.Load() || b.owner.run.Load() != b {
		return false
	}
	done, life := ctx.Done(), b.life.Done()
	current := func() bool {
		select {
		case <-done:
			return false
		case <-life:
			return false
		default:
		}
		return !b.owner.closed.Load() && b.owner.run.Load() == b
	}
	if ctx.Err() != nil || b.life.Err() != nil || !current() || !b.Current() || !current() {
		return false
	}
	if t != nil && (!t.Scope.Valid() || t.Epoch == 0 || t.Session == "" || !b.Held(*t)) {
		return false
	}
	return current()
}
func (b *accountRun) live(ctx context.Context) bool {
	return b.alive(ctx, nil)
}

func samePrivateActor(a, b c.Actor) bool {
	if !validSession(a) || !validSession(b) || a.Ticket != b.Ticket || b.At.Before(a.At) {
		return false
	}
	first, last := a.Registry.Owner, b.Registry.Owner
	d := a.Ticket.Scope.Device
	x, y := a.Registry.Machines[d], b.Registry.Machines[d]
	return first.ID == last.ID && first.Generation == last.Generation && first.Revision == last.Revision &&
		first.PinEpoch == last.PinEpoch && x.ID == y.ID && x.Revision == y.Revision && x.Epoch == y.Epoch &&
		x.Info.Platform == y.Info.Platform && x.Attempts.Failures == y.Attempts.Failures && x.Attempts.Until.Truncate(time.Microsecond).Equal(y.Attempts.Until.Truncate(time.Microsecond))
}
func (b *accountRun) check(ctx context.Context, tx *sql.Tx, a c.Actor) error {
	if tx == nil || !b.alive(ctx, &a.Ticket) {
		return c.Unavailable
	}
	if !validSession(a) || a.At.Nanosecond()%1000 != 0 {
		return c.Denied
	}
	fresh, err := b.Actor(ctx, tx, a.Ticket)
	if err != nil || !samePrivateActor(a, fresh) || !b.alive(ctx, &a.Ticket) {
		return c.Denied
	}
	return nil
}

func privateHash(v any) []byte {
	data, err := json.Marshal(v)
	defer clear(data)
	if err != nil {
		return nil
	}
	sum := sha256.Sum256(data)
	return sum[:]
}
func privateWrite(ctx context.Context, tx *sql.Tx, q string, args ...any) error {
	result, err := tx.ExecContext(ctx, q, args...)
	if err != nil || ctx.Err() != nil {
		return c.Unavailable
	}
	n, err := result.RowsAffected()
	if err != nil || n != 1 {
		return c.Stale
	}
	return nil
}

type accountCipher func(context.Context, []byte, []byte) ([]byte, error)

// Distinct AAD for each account table, scope and record revision. Do not
// persist raw device tickets, ACLs, private handles or resolved subjects.
func accountSeal(ctx context.Context, seal, open accountCipher, domain []any, v any) ([]byte, error) {
	aad, err := json.Marshal(domain)
	if err != nil {
		return nil, c.Invalid
	}
	raw, err := json.Marshal(v)
	defer clear(raw)
	if err != nil || len(raw) > 4<<20 {
		return nil, c.Invalid
	}
	input := bytes.Clone(raw)
	defer clear(input)
	sealed, err := seal(ctx, aad, input)
	if err != nil || len(sealed) != len(raw)+32 || bytes.Equal(raw, sealed) || ctx.Err() != nil {
		return nil, c.Unavailable
	}
	check, err := open(ctx, aad, bytes.Clone(sealed))
	defer clear(check)
	if err != nil || !bytes.Equal(check, raw) || ctx.Err() != nil {
		return nil, c.Stale
	}
	return sealed, nil
}
func accountOpen(ctx context.Context, open accountCipher, domain []any, sealed []byte, v any) error {
	aad, err := json.Marshal(domain)
	if err != nil || len(sealed) <= 32 || len(sealed) > (4<<20)+32 {
		return c.Stale
	}
	data, err := open(ctx, aad, sealed)
	defer clear(data)
	if err != nil || json.Unmarshal(data, v) != nil || ctx.Err() != nil {
		return c.Stale
	}
	canonical, err := json.Marshal(v)
	defer clear(canonical)
	if err != nil || !bytes.Equal(canonical, data) {
		return c.Stale
	}
	return nil
}
