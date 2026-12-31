package m3flow

import (
	"context"
	"database/sql"

	"ultratel.local/chat/internal/alerts"
	c "ultratel.local/chat/internal/chatcore"
	flow "ultratel.local/chat/internal/chatflow"
	"ultratel.local/chat/internal/contacts"
	p "ultratel.local/chat/internal/profile"
	"ultratel.local/chat/internal/quota"
	r "ultratel.local/chat/internal/retention"
)

// BaseDomain contains the existing authorities outside the contact book.
// Contact SQL owns neither a second room store nor independent permissions.
type BaseDomain interface {
	quota.ReservationUnit
	MessageHost
	SendHost
	Boundary(c.Actor, flow.Request) (Boundary, error)
	ResolveRetention(c.Actor, string) (p.Directory, c.Room, r.Policy, uint64, r.Period, string, error)
	StoreRetention(r.Policy, uint64) error
	Preferences(c.Actor) (alerts.Prefs, map[string]bool, error)
	WritePreferences(c.Actor, alerts.Prefs) error
}

type OpenBaseDomain func(context.Context, *sql.Tx) (BaseDomain, error)

type contactDomain struct {
	BaseDomain
	*contacts.DirectoryRows
}

var _ DomainHost = contactDomain{}

// OpenContactDomain creates exactly one book snapshot per DomainHost. Merely
// opening a domain for a read, replay or history lookup performs no writes.
func OpenContactDomain(base OpenBaseDomain, repo *contacts.Repository) OpenDomain {
	if base == nil || repo == nil {
		return nil
	}
	return func(ctx context.Context, tx *sql.Tx) (DomainHost, error) {
		if nilObjectDependency(ctx) || ctx.Err() != nil || tx == nil {
			return nil, c.Unavailable
		}
		directory, err := repo.OpenDirectory(ctx, tx)
		if err != nil {
			return nil, c.Unavailable
		}
		unit, err := base(ctx, tx)
		if err != nil || nilObjectDependency(unit) || ctx.Err() != nil {
			return nil, c.Unavailable
		}
		return contactDomain{BaseDomain: unit, DirectoryRows: directory}, nil
	}
}
