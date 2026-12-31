package host

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"database/sql"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	r "ultratel.local/chat/m5runtime"
)

// ChatProfile supplies independently trusted pins and role-specific credentials.
type ChatProfile struct {
	Pins                ReleasePins
	Catalog             r.CatalogPin
	Policy, Chat, Rooms Postgres
	Prepare             func(context.Context, *r.CatalogTrust, *sql.DB, *sql.DB, *sql.DB) (ChatPorts, error)
	Provide             func(context.Context, *r.CatalogTrust, *sql.DB) (ChatConnectors, error)
	Current             func() bool
	Revoked             <-chan struct{}
	Close               func()
}

// ChatAcquirer consumes the profile on the first Acquire call. The caller must
// close an unused profile. SignedProvision verifies the release signature.
func ChatAcquirer(profile ChatProfile) func(context.Context, ReleaseManifest, []byte, []byte) (Deployment, error) {
	profile.Pins.Key = slices.Clone(profile.Pins.Key)
	profile.Catalog.Key = slices.Clone(profile.Catalog.Key)
	profile.Catalog.ReleaseHosts = slices.Clone(profile.Catalog.ReleaseHosts)
	for _, db := range [...]*Postgres{&profile.Policy, &profile.Chat, &profile.Rooms} {
		if db.CA != nil {
			db.CA = db.CA.Clone()
		}
	}

	var used, closed atomic.Bool
	var once sync.Once
	closeRole := func() {
		once.Do(func() {
			closed.Store(true)
			defer func() { _ = recover() }()
			if profile.Close != nil {
				profile.Close()
			}
		})
	}
	return func(ctx context.Context, m ReleaseManifest, inputs, catalog []byte) (d Deployment, err error) {
		if !used.CompareAndSwap(false, true) {
			return Deployment{}, errInvalidRelease
		}
		defer func() {
			if recover() != nil || err != nil {
				closeRole()
				d, err = Deployment{}, errInvalidRelease
			}
		}()

		p, pin := profile.Pins, profile.Catalog
		if p.Environment != "staging" || p.Role != "chat" || !validReleaseDigest(p.Tree) ||
			p.Edition == 0 || len(p.Key) != ed25519.PublicKeySize || !validReleaseKey([ed25519.PublicKeySize]byte(p.Key)) ||
			pin.Environment != p.Environment || pin.Edition == 0 || len(pin.Key) != ed25519.PublicKeySize ||
			!validReleaseKey([ed25519.PublicKeySize]byte(pin.Key)) || bytes.Equal(p.Key, pin.Key) ||
			m.Environment != p.Environment || m.Role != p.Role || m.Tree != p.Tree || m.Edition != p.Edition ||
			!m.validDatabase() || profile.Prepare == nil || profile.Provide == nil ||
			profile.Current == nil || profile.Revoked == nil || profile.Close == nil ||
			profile.Policy.Role == profile.Chat.Role || profile.Policy.Role == profile.Rooms.Role ||
			profile.Chat.Role == profile.Rooms.Role {
			return Deployment{}, errInvalidRelease
		}
		roles := [...]Postgres{profile.Policy, profile.Chat, profile.Rooms}
		for _, db := range roles {
			if db.Environment != p.Environment || !postgresIdentifier.MatchString(db.Role) ||
				db.Address.String() != m.DatabaseAddress || db.Port != m.DatabasePort ||
				db.Database != m.Database || db.ServerName != m.DatabaseHost ||
				db.CA == nil || len(db.CA.Subjects()) == 0 || db.Client == nil || db.Current == nil {
				return Deployment{}, errInvalidRelease
			}
		}

		active := func() bool {
			if closed.Load() || ownerNil(ctx) || !chatContextLive(ctx) {
				return false
			}
			select {
			case <-profile.Revoked:
				return false
			default:
			}
			now := time.Now().Unix()
			return now >= m.From && now < m.Until
		}
		current := func() (ok bool) {
			defer func() {
				if recover() != nil {
					ok = false
				}
			}()
			if !active() || !profile.Current() || !active() {
				return false
			}
			for _, db := range roles {
				if !db.Current(ctx, db.Environment, db.Role) || !active() {
					return false
				}
			}
			return true
		}
		if !current() {
			return Deployment{}, errInvalidRelease
		}
		stores := ChatStores{
			Policy:  profile.Policy,
			Chat:    profile.Chat,
			Rooms:   profile.Rooms,
			Prepare: profile.Prepare,
		}
		d, err = NewChatDeployment(ctx, m, inputs, catalog, pin, stores, profile.Provide, current, profile.Revoked, closeRole)
		if err != nil || !current() {
			return Deployment{}, errInvalidRelease
		}
		return d, nil
	}
}
