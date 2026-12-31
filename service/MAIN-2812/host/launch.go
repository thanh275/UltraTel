package host

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"os/signal"
	"syscall"

	inbox "ultratel.local/chat/m5inbox"
	r "ultratel.local/chat/m5runtime"
)

var errLaunch = errors.New("service unavailable")

// Provision independently authenticates one role, its environment and signed
// pins. It must return Close even on partial acquisition, or release everything
// itself. Each subordinate must fence authority at use.
type Provision func(context.Context) (Deployment, error)

// Deployment is owned by the signed supervisor. Exactly one role may run so
// private workers cannot share grants with another role. The supervisor retains
// exclusive ownership of all granted handles until completion. Current must consult
// fresh authority through release. On invalidation the supervisor must synchronously
// close Revoked, never send a single value. Close joins and releases all work.
type Deployment struct {
	Environment string
	Chat        *ChatDeployment
	Private     *PrivateDeployment
	Archive     *ArchiveDeployment
	Expiry      *ExpiryDeployment
	Collection  *CollectionDeployment
	Control     *ControlDeployment
	Current     func() bool
	Revoked     <-chan struct{}
	Close       func()
}

type ChatDeployment struct {
	Process ChatProcess
	Stores  ChatStores
	Provide func(context.Context, *r.CatalogTrust, *sql.DB) (ChatConnectors, error)
}

type PrivateDeployment struct {
	Owner   OwnerProcess
	Metrics inbox.MetricHost
}

// Launch runs one supervisor-provisioned process lifetime without restart.
func Launch(ctx context.Context, source Provision) (result error) {
	defer func() {
		if recover() != nil {
			result = errLaunch
		}
	}()
	if ownerNil(ctx) || source == nil || ctx.Err() != nil {
		return errLaunch
	}
	signals, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()
	child, cancel := context.WithCancel(signals)
	defer cancel()
	if !chatContextLive(child) {
		return errLaunch
	}
	d, err := source(child)
	defer func() {
		cancel()
		if d.Close != nil {
			d.Close()
		}
		select {
		case <-d.Revoked:
			result = errLaunch
		default:
		}
	}()
	roles := 0
	if d.Chat != nil {
		roles++
	}
	if d.Private != nil {
		roles++
	}
	if d.Archive != nil {
		roles++
	}
	if d.Expiry != nil {
		roles++
	}
	if d.Collection != nil {
		roles++
	}
	if d.Control != nil {
		roles++
	}
	if err != nil || !chatContextLive(child) || d.Close == nil || d.Current == nil ||
		d.Revoked == nil || roles != 1 ||
		!originEnvironment.MatchString(d.Environment) {
		return errLaunch
	}

	finished := make(chan struct{})
	joined := make(chan struct{})
	go func() {
		defer close(joined)
		select {
		case <-d.Revoked:
			cancel()
		case <-finished:
		}
	}()
	defer func() {
		close(finished)
		<-joined
	}()
	live := func() bool {
		select {
		case <-d.Revoked:
			return false
		default:
		}
		if !chatContextLive(child) || !d.Current() {
			return false
		}
		select {
		case <-d.Revoked:
			return false
		default:
			return chatContextLive(child)
		}
	}

	if d.Chat != nil {
		chat := *d.Chat
		p := chat.Process
		if p.Environment != d.Environment || p.Origins.Validate(d.Environment) != nil ||
			p.CatalogPin.Environment != d.Environment || p.Origins.Owner != "https://"+p.CatalogPin.OwnerHost ||
			p.Bind != nil || (p.Revoked != nil && p.Revoked != d.Revoked) ||
			chat.Provide == nil || !live() {
			return errLaunch
		}
		p.Revoked = d.Revoked
		provide := func(lifetime context.Context, catalog *r.CatalogTrust, db *sql.DB) (ChatConnectors, error) {
			if !chatContextLive(lifetime) || !live() {
				var empty ChatConnectors
				return empty, errLaunch
			}
			connectors, err := chat.Provide(lifetime, catalog, db)
			if err != nil || !chatContextLive(lifetime) || !live() {
				return connectors, errLaunch
			}
			return connectors, nil
		}
		err = RunConnectedChat(child, p, chat.Stores, provide)
	} else if d.Archive != nil {
		err = d.Archive.run(child, d.Environment, live)
	} else if d.Private != nil {
		private := *d.Private
		p := private.Owner
		if p.Environment != d.Environment || p.Origins.Validate(d.Environment) != nil ||
			p.Read == nil || p.Observe == nil || p.Consume == nil ||
			ownerNil(p.Directory) || ownerNil(p.Fences) || ownerNil(p.Assets) || !live() {
			return errLaunch
		}
		err = RunPrivateServices(child, p, private.Metrics, d.Revoked)
	} else {
		if !live() {
			return errLaunch
		}
		switch {
		case d.Expiry != nil:
			expiry := *d.Expiry
			err = expiry.run(child, d.Environment, live)
		case d.Collection != nil:
			collection := *d.Collection
			err = collection.run(child, d.Environment, live)
		case d.Control != nil:
			control := *d.Control
			err = control.run(child, d.Environment, live)
		default:
			return errLaunch
		}
		if !live() || err != nil {
			return errLaunch
		}
		return nil
	}
	if err != nil || !live() {
		return errLaunch
	}
	return nil
}
