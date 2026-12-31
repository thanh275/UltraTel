package m5runtime

import (
	"context"
	"database/sql"
	"sync"
	"time"

	"ultratel.local/chat/internal/admin"
)

// ownerGrant is an immutable snapshot from the independent grant authority.
// A change of role, pool, principal or catalog must advance revision.
type ownerGrant struct {
	principal                 Principal
	role                      string
	revision                  uint64
	store                     *sql.DB
	policy, registration      *sql.DB
	catalog                   *CatalogTrust
	ownerOrigin, publicOrigin string
}

type readOwnerGrant func(context.Context) (ownerGrant, error)

func (g ownerGrant) valid() bool {
	return g.role == "owner" &&
		g.revision != 0 &&
		g.store != nil &&
		g.policy != nil &&
		g.registration != nil &&
		g.store != g.policy &&
		g.store != g.registration &&
		g.policy != g.registration &&
		g.catalog != nil &&
		g.catalog.environment == g.principal.Environment &&
		!g.catalog.invitations &&
		g.catalog.directory == nil &&
		g.catalog.validAt(time.Now())
}

// ownerBinding belongs to one supervisor lifetime. Never reuse it after loss.
type ownerBinding struct {
	lifetime context.Context
	cancel   context.CancelFunc
	once     sync.Once
	grant    ownerGrant
	read     readOwnerGrant
	auth     *OwnerAuth
	channel  Channel
}

func (b *ownerBinding) invalidate() {
	if b == nil {
		return
	}
	b.once.Do(func() {
		b.cancel()
		b.auth.Invalidate()
	})
}

func (b *ownerBinding) check(ctx context.Context) error {
	if b == nil || ctx == nil || ctx.Err() != nil || b.lifetime.Err() != nil {
		return unavailable
	}
	current, err := b.read(ctx)
	if err != nil || current != b.grant || !current.valid() {
		b.invalidate()
		return unavailable
	}
	if ctx.Err() != nil || b.lifetime.Err() != nil {
		return unavailable
	}
	return nil
}

// Link each operation to both the caller and the supervisor.
func ownerGuard[T any](ctx context.Context, b *ownerBinding, run func(context.Context) (T, error)) (T, error) {
	var zero T
	if b == nil || ctx == nil || ctx.Err() != nil || b.lifetime.Err() != nil {
		return zero, unavailable
	}
	op, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(b.lifetime, cancel)
	defer cancel()
	defer stop()

	if b.check(op) != nil {
		return zero, unavailable
	}
	result, err := run(op)
	if b.check(op) != nil || err != nil || op.Err() != nil || b.lifetime.Err() != nil {
		return zero, unavailable
	}
	return result, nil
}

type ownerPresence struct {
	binding *ownerBinding
	source  Presence
}

func (p *ownerPresence) Live(ctx context.Context, who Principal) (uint64, error) {
	if p == nil || p.binding == nil || who != p.binding.grant.principal {
		return 0, unavailable
	}
	return ownerGuard(ctx, p.binding, func(op context.Context) (uint64, error) {
		return p.source.Live(op, who)
	})
}

func (p *ownerPresence) Confirm(ctx context.Context, intent Intent) (Proof, error) {
	if p == nil || p.binding == nil || intent.Principal != p.binding.grant.principal {
		return Proof{}, unavailable
	}
	return ownerGuard(ctx, p.binding, func(op context.Context) (Proof, error) {
		return p.source.Confirm(op, intent)
	})
}

// Expose only the existing admin.Auth method set, never *OwnerAuth.
type ownerMethods interface {
	admin.Auth
}

type ownerAuthView struct {
	ownerMethods
}

// The supervisor supplies the expected scope separately from the live grant.
// Neither the pool nor the catalog can be substituted at handoff.
func bindOwner(
	parent context.Context,
	who Principal,
	store *sql.DB,
	ownerOrigin, publicOrigin string,
	catalog *CatalogTrust,
	read readOwnerGrant,
	observe ObserveMac,
	consume ConsumeMFA,
	directory PhoneDirectory,
	fences admin.Fences,
) (*ownerBinding, error) {
	if parent == nil || parent.Err() != nil || store == nil || catalog == nil ||
		read == nil || observe == nil || consume == nil || directory == nil || fences == nil {
		return nil, unavailable
	}

	grant, err := read(parent)
	if err != nil || parent.Err() != nil || !grant.valid() ||
		grant.principal != who || grant.store != store || grant.catalog != catalog ||
		grant.ownerOrigin != ownerOrigin || grant.publicOrigin != publicOrigin {
		return nil, unavailable
	}

	lifetime, cancel := context.WithCancel(parent)
	b := &ownerBinding{
		lifetime: lifetime,
		cancel:   cancel,
		grant:    grant,
		read:     read,
	}

	source, err := BindPresence(who,
		func(ctx context.Context, p Principal) (MacState, error) {
			if p != who {
				return MacState{}, unavailable
			}
			return ownerGuard(ctx, b, func(op context.Context) (MacState, error) {
				return observe(op, p)
			})
		},
		func(ctx context.Context, x Intent) (Proof, error) {
			if x.Principal != who {
				return Proof{}, unavailable
			}
			return ownerGuard(ctx, b, func(op context.Context) (Proof, error) {
				return consume(op, x)
			})
		},
	)
	if err != nil {
		cancel()
		return nil, unavailable
	}

	auth, err := NewOwnerAuth(who, &ownerPresence{binding: b, source: source})
	if err != nil {
		cancel()
		return nil, unavailable
	}
	b.auth = auth
	context.AfterFunc(lifetime, b.invalidate)

	channel, err := OwnerChannel(store, ownerOrigin, publicOrigin, catalog, auth, directory, fences)
	if err != nil {
		b.invalidate()
		return nil, unavailable
	}
	channel.Service.Auth = ownerAuthView{ownerMethods: auth}
	b.channel = channel

	if b.check(lifetime) != nil {
		b.invalidate()
		return nil, unavailable
	}
	return b, nil
}

func (b *ownerBinding) handoff(ctx context.Context, store *sql.DB) (Channel, error) {
	if b == nil || store == nil || store != b.grant.store {
		return Channel{}, unavailable
	}
	return ownerGuard(ctx, b, func(op context.Context) (Channel, error) {
		c := b.channel
		if c.Service.DB != store || c.Service.Owner != b.grant.principal.Owner ||
			c.Service.MacSHA256 != b.grant.principal.Mac ||
			c.Service.Environment != b.grant.principal.Environment ||
			c.Service.Origin != b.grant.ownerOrigin || c.PublicOrigin != b.grant.publicOrigin {
			return Channel{}, unavailable
		}
		if _, _, err := c.check(); err != nil || op.Err() != nil {
			return Channel{}, unavailable
		}
		return c, nil
	})
}
