package m5runtime

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"io/fs"
	"strings"

	"ultratel.local/chat/internal/admin"
)

// OwnerGrant is a trusted snapshot supplied by the independent grant authority.
type OwnerGrant struct {
	Principal                 Principal
	Role                      string
	Revision                  uint64
	Store                     *sql.DB
	Policy, Registration      *sql.DB
	Catalog                   *CatalogTrust
	OwnerOrigin, PublicOrigin string
}

func (g OwnerGrant) internal() ownerGrant {
	return ownerGrant{
		principal:    g.Principal,
		role:         g.Role,
		revision:     g.Revision,
		store:        g.Store,
		policy:       g.Policy,
		registration: g.Registration,
		catalog:      g.Catalog,
		ownerOrigin:  g.OwnerOrigin,
		publicOrigin: g.PublicOrigin,
	}
}

// RunOwnerSupervisor pins the independently provisioned grant for one lifetime.
func RunOwnerSupervisor(
	supervisor context.Context,
	expected OwnerGrant,
	read func(context.Context) (OwnerGrant, error),
	observe ObserveMac,
	consume ConsumeMFA,
	directory PhoneDirectory,
	fences admin.Fences,
	addr string,
	key tls.Certificate,
	macCA *x509.CertPool,
	assets fs.FS,
) error {
	grant := expected.internal()
	who := grant.principal
	if supervisor == nil || supervisor.Done() == nil || supervisor.Err() != nil ||
		read == nil || observe == nil || consume == nil || directory == nil ||
		fences == nil || addr == "" || macCA == nil || assets == nil ||
		!label.MatchString(who.Owner) || !label.MatchString(who.Environment) ||
		!digest.MatchString(who.Mac) || !grant.valid() {
		return unavailable
	}
	owner, ownerErr := origin(grant.ownerOrigin)
	public, publicErr := origin(grant.publicOrigin)
	if ownerErr != nil || publicErr != nil ||
		strings.EqualFold(owner.Hostname(), public.Hostname()) ||
		owner.Hostname() != grant.catalog.ownerHost {
		return unavailable
	}

	pinned := func(ctx context.Context) (ownerGrant, error) {
		if ctx == nil || ctx.Err() != nil || supervisor.Err() != nil {
			return ownerGrant{}, unavailable
		}
		live, err := read(ctx)
		current := live.internal()
		if err != nil || current != grant || !current.valid() ||
			ctx.Err() != nil || supervisor.Err() != nil {
			return ownerGrant{}, unavailable
		}
		return current, nil
	}

	return runOwnerLifetime(
		supervisor, grant, who, grant.ownerOrigin, grant.publicOrigin,
		grant.catalog, grant.store, grant.policy, grant.registration,
		pinned, observe, consume, directory, fences, addr, key, macCA, assets,
	)
}
