package m5runtime

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"sync"
	"time"

	"ultratel.local/chat/internal/admin"
)

// The verifier is outside HTTP and outside the browser. It must verify the
// paired device, live private tunnel and authenticator with user verification.
// Return a monotonically increasing epoch on repair, revocation or reconnect.
// Confirm must atomically consume one challenge for the exact intent. Do not
// implement with a prompt acknowledgement, a cookie or a forwarded header.
type Presence interface {
	Live(context.Context, Principal) (uint64, error)
	Confirm(context.Context, Intent) (Proof, error)
}
type Principal struct{ Owner, Mac, Environment string }
type Intent struct {
	Principal                              Principal
	Epoch                                  uint64
	Purpose, Nonce, SessionDigest, Binding string
}
type Proof struct {
	Intent                          Intent
	VerifiedAt                      time.Time
	UserVerified, PhishingResistant bool
}

// One supervisor and one owner at a time. Losing the process loses access.
// Never pool this across replicas. Never log the session, handle or proof.
type OwnerAuth struct {
	mu       sync.Mutex
	identity Principal
	verifier Presence
	revision uint64
	busy     bool
	live     admin.Session
	until    time.Time
	epoch    uint64
	used     map[string]bool
}

var _ admin.Auth = (*OwnerAuth)(nil)

func NewOwnerAuth(identity Principal, verifier Presence) (*OwnerAuth, error) {
	if verifier == nil || !label.MatchString(identity.Owner) || !label.MatchString(identity.Environment) || !digest.MatchString(identity.Mac) {
		return nil, unavailable
	}
	return &OwnerAuth{identity: identity, verifier: verifier}, nil
}
func freshID() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", unavailable
	}
	return hex.EncodeToString(b[:]), nil
}
func (a *OwnerAuth) clearLocked() {
	a.revision++
	a.live = admin.Session{}
	a.used = nil
	a.until = time.Time{}
	a.epoch = 0
}

// The independent channel watchdog calls this even without an HTTP request.
func (a *OwnerAuth) Invalidate() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.clearLocked()
}
func (a *OwnerAuth) expire(rev uint64) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.revision == rev {
		a.clearLocked()
	}
}
func (a *OwnerAuth) finish() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.busy = false
}
func (a *OwnerAuth) matches(mac, handle string) bool {
	now := time.Now()
	return a.epoch > 0 && mac == a.identity.Mac && len(handle) == 64 && subtle.ConstantTimeCompare([]byte(handle), []byte(a.live.Handle)) == 1 && !now.Before(a.live.Issued) && now.Before(a.live.Expires) && now.Before(a.until)
}
func (a *OwnerAuth) checkPresence(ctx context.Context, epoch uint64) error {
	if ctx.Err() != nil || epoch == 0 || a.verifier == nil {
		return unavailable
	}
	current, err := a.verifier.Live(ctx, a.identity)
	if err != nil || current != epoch || ctx.Err() != nil {
		return unavailable
	}
	return nil
}
func (a *OwnerAuth) approve(ctx context.Context, epoch uint64, kind, handle, binding string) (time.Time, error) {
	nonce, err := freshID()
	if err != nil || epoch == 0 || ctx.Err() != nil {
		return time.Time{}, unavailable
	}
	h := sha256.Sum256([]byte(handle))
	intent := Intent{Principal: a.identity, Epoch: epoch, Purpose: kind, Nonce: nonce, SessionDigest: hex.EncodeToString(h[:]), Binding: binding}
	start := time.Now()
	proof, err := a.verifier.Confirm(ctx, intent)
	now := time.Now()
	if err != nil || proof.Intent != intent || !proof.UserVerified || !proof.PhishingResistant || proof.VerifiedAt.Before(start.UTC()) || proof.VerifiedAt.After(now.UTC()) || now.Sub(start) > time.Minute || ctx.Err() != nil {
		return time.Time{}, unavailable
	}
	return proof.VerifiedAt.UTC(), nil
}
func (a *OwnerAuth) Enter(parent context.Context, mac, environment string) (admin.Session, error) {
	var zero admin.Session
	if a == nil || a.verifier == nil || mac != a.identity.Mac || environment != a.identity.Environment {
		return zero, unavailable
	}
	a.mu.Lock()
	if a.busy {
		a.mu.Unlock()
		return zero, unavailable
	}
	a.busy = true
	rev := a.revision
	a.mu.Unlock()
	defer a.finish()
	ctx, cancel := context.WithTimeout(parent, 15*time.Second)
	defer cancel()
	epoch, err := a.verifier.Live(ctx, a.identity)
	if err != nil || epoch == 0 {
		return zero, unavailable
	}
	id, err := freshID()
	if err != nil {
		return zero, unavailable
	}
	if _, err = a.approve(ctx, epoch, "enter", id, ""); err != nil || a.checkPresence(ctx, epoch) != nil {
		return zero, unavailable
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.revision != rev || ctx.Err() != nil {
		return zero, unavailable
	}
	a.clearLocked()
	now := time.Now()
	a.until = now.Add(10 * time.Minute)
	a.epoch = epoch
	a.used = make(map[string]bool)
	a.live = admin.Session{Owner: a.identity.Owner, Mac: mac, Handle: id, Environment: environment, Issued: now.UTC(), Expires: a.until.UTC(), Paired: true, Private: true, MFA: true}
	return a.live, nil
}
func (a *OwnerAuth) Recheck(parent context.Context, mac, handle string) (admin.Session, error) {
	var zero admin.Session
	if a == nil {
		return zero, unavailable
	}
	a.mu.Lock()
	if !a.matches(mac, handle) {
		a.mu.Unlock()
		return zero, unavailable
	}
	rev, epoch := a.revision, a.epoch
	a.mu.Unlock()
	ctx, cancel := context.WithTimeout(parent, 2*time.Second)
	defer cancel()
	if a.checkPresence(ctx, epoch) != nil {
		a.expire(rev)
		return zero, unavailable
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if rev != a.revision || !a.matches(mac, handle) || ctx.Err() != nil {
		return zero, unavailable
	}
	return a.live, nil
}
func (a *OwnerAuth) StepUp(parent context.Context, handle, mac, binding string) (admin.Approval, error) {
	var zero admin.Approval
	if a == nil || parent == nil || parent.Err() != nil || !digest.MatchString(binding) {
		return zero, unavailable
	}
	a.mu.Lock()
	if parent.Err() != nil || a.busy || !a.matches(mac, handle) || a.used == nil || a.used[binding] || len(a.used) >= 1024 {
		a.mu.Unlock()
		return zero, unavailable
	}
	rev, epoch := a.revision, a.epoch
	a.used[binding] = true
	a.busy = true
	a.mu.Unlock()
	defer a.finish()
	ctx, cancel := context.WithTimeout(parent, 15*time.Second)
	defer cancel()
	if a.checkPresence(ctx, epoch) != nil {
		a.expire(rev)
		return zero, unavailable
	}
	at, err := a.approve(ctx, epoch, "commit", handle, binding)
	if a.checkPresence(ctx, epoch) != nil {
		a.expire(rev)
		return zero, unavailable
	}
	if err != nil {
		return zero, unavailable
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if rev != a.revision || epoch != a.epoch || !a.matches(mac, handle) || ctx.Err() != nil || at.Before(a.live.Issued) || !a.used[binding] {
		return zero, unavailable
	}
	return admin.Approval{Session: a.live, Binding: binding, At: at}, nil
}
func (a *OwnerAuth) Exit(_ context.Context, mac, handle string) error {
	if a == nil {
		return unavailable
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.matches(mac, handle) {
		return unavailable
	}
	a.clearLocked()
	return nil
}
