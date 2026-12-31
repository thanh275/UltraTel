package m5runtime

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"io/fs"
	"time"

	"ultratel.local/chat/internal/admin"
)

// Preserve cancellation and deadlines without exposing values or causes.
type ownerLifetimeSignal interface {
	Deadline() (time.Time, bool)
	Done() <-chan struct{}
	Err() error
}

type ownerLifetimeScope struct {
	ownerLifetimeSignal
}

func (ownerLifetimeScope) Value(any) any { return nil }

// The supervisor supplies a dedicated revocable session and frozen inputs.
func runOwnerLifetime(
	supervisor context.Context,
	expected ownerGrant,
	who Principal,
	ownerOrigin, publicOrigin string,
	catalog *CatalogTrust,
	store, policy, registration *sql.DB,
	read readOwnerGrant,
	observe ObserveMac,
	consume ConsumeMFA,
	directory PhoneDirectory,
	fences admin.Fences,
	addr string,
	key tls.Certificate,
	macCA *x509.CertPool,
	assets fs.FS,
) error {
	if supervisor == nil || supervisor.Done() == nil || supervisor.Err() != nil ||
		catalog == nil || read == nil || observe == nil || consume == nil ||
		directory == nil || fences == nil || macCA == nil || assets == nil ||
		!expected.valid() || expected.principal != who ||
		expected.ownerOrigin != ownerOrigin || expected.publicOrigin != publicOrigin ||
		expected.catalog != catalog || expected.store != store ||
		expected.policy != policy || expected.registration != registration {
		return unavailable
	}

	until := catalog.until
	if deadline, ok := supervisor.Deadline(); ok && deadline.Before(until) {
		until = deadline
	}
	if !time.Now().Before(until) {
		return unavailable
	}

	session, cancel := context.WithDeadline(ownerLifetimeScope{supervisor}, until)
	defer cancel()

	pinned := func(ctx context.Context) (ownerGrant, error) {
		if ctx == nil || ctx.Err() != nil || session.Err() != nil ||
			supervisor.Err() != nil || !time.Now().Before(until) {
			return ownerGrant{}, unavailable
		}
		current, err := read(ownerLifetimeScope{ctx})
		if err != nil || current != expected || !current.valid() ||
			ctx.Err() != nil || session.Err() != nil ||
			supervisor.Err() != nil || !time.Now().Before(until) {
			return ownerGrant{}, unavailable
		}
		return current, nil
	}

	b, err := bindOwner(
		session, who, store, ownerOrigin, publicOrigin, catalog, pinned,
		func(ctx context.Context, p Principal) (MacState, error) {
			return observe(ownerLifetimeScope{ctx}, p)
		},
		func(ctx context.Context, intent Intent) (Proof, error) {
			return consume(ownerLifetimeScope{ctx}, intent)
		},
		directory, fences,
	)
	if err != nil || b == nil {
		return unavailable
	}
	defer b.invalidate()

	if b.check(b.lifetime) != nil {
		return unavailable
	}
	c, err := b.handoff(b.lifetime, store)
	if err != nil {
		return unavailable
	}
	if b.check(b.lifetime) != nil || supervisor.Err() != nil ||
		b.lifetime.Err() != nil || !time.Now().Before(until) {
		return unavailable
	}

	_ = c.ServeOwner(b.lifetime, addr, key, macCA, assets)
	return unavailable
}
