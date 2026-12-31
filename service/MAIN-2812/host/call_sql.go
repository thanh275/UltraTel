package host

import (
	"context"
	"database/sql"
	"sync"
	"sync/atomic"

	"ultratel.local/chat/internal/devices"

	"ultratel.local/chat/internal/m4flow"
	inbox "ultratel.local/chat/m5inbox"
	r "ultratel.local/chat/m5runtime"
)

// CallSQL belongs to one private supervisor. Acquire must first exclude the
// old writer and synchronously fence every old transport and pending track.
// Its loss channel closes on authority loss. Key returns a disposable copy.
// Register binds RT observations and private A3 control issuance. Room
// and profile rights come only from the installed WithCallProjectionSQL pair.
// After recovery the private scheduler, A4 and RT observers may call
// authority.Rows().Control. Control must authenticate the
// original event under the supplied transaction and approve the entire
// locked snapshot, writer mark and ordered effects. Use CallControlBinding
// on the stable event nonce and retain exclusivity until Release. Check
// compares the original full CallControlGrant, including its UTC expiry.
// No supervisor capability is exposed as an HTTP route.
type CallSQL struct {
	projection *callProjection
	Acquire    func(context.Context, string) (lost <-chan struct{}, release func(), err error)
	Key        func(context.Context, string) ([]byte, error)
	Device     m4flow.ConsumeDevice
	Hold       m4flow.HoldInstalled
	Control    m4flow.HoldCallControl
	Register   func(context.Context, *inbox.CallAuthority, IssueCallControl) (func(), error)
}

// IssueCallControl is called only by the authenticated A3 authority with a
// server-resolved ticket. A reference is never returned on uncertain commit.
type IssueCallControl func(context.Context, devices.Ticket, string, string) (string, error)

func issueCallControl(db *sql.DB, rows *m4flow.NativeRows, current func() bool) IssueCallControl {
	return func(ctx context.Context, t devices.Ticket, call, kind string) (string, error) {
		if !chatContextLive(ctx) || !current() {
			return "", errChatUnavailable
		}
		if _, ok := ctx.Deadline(); !ok {
			return "", errChatUnavailable
		}
		tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
		if err != nil {
			return "", errChatUnavailable
		}
		defer tx.Rollback()
		ref, err := rows.IssueControl(ctx, tx, t, call, kind)
		if err != nil || ref == "" || !current() || !chatContextLive(ctx) || tx.Commit() != nil || !current() || !chatContextLive(ctx) {
			return "", errChatUnavailable
		}
		return ref, nil
	}
}

// Retire each independently. A failing downstream closer must never
// prevent the remaining owner callbacks from running.
func retireCallBinding(drop func()) {
	if drop == nil {
		return
	}
	defer func() { _ = recover() }()
	drop()
}

// CallChatAcquirer feeds the existing signed chat launch, BindCalls and
// Channel.ServeChat. No alternate listener or unsigned launch path.
func CallChatAcquirer(p ChatProfile, b CallSQL) func(context.Context, ReleaseManifest, []byte, []byte) (Deployment, error) {
	prepare, provide := p.Prepare, p.Provide
	var mu sync.Mutex
	var active *inbox.CallAuthority
	var pool *sql.DB
	var live func() bool
	p.Prepare = func(ctx context.Context, catalog *r.CatalogTrust, policy, chat, rooms *sql.DB) (out ChatPorts, result error) {
		var empty ChatPorts
		var ports ChatPorts
		defer func() {
			if recover() != nil {
				retireCallBinding(ports.Close)
				out, result = empty, errChatUnavailable
			}
		}()
		if prepare == nil || provide == nil || b.projection == nil || !chatContextLive(ctx) || chat == nil || rooms == nil || chat == rooms || b.Acquire == nil || b.Key == nil || b.Device == nil || b.Hold == nil || b.Control == nil || b.Register == nil || p.Current == nil || p.Revoked == nil || !p.Current() {
			return empty, errChatUnavailable
		}
		var err error
		if !b.projection.started.CompareAndSwap(false, true) {
			return empty, errChatUnavailable
		}
		turn := new(callPreparation)
		scope := context.WithValue(ctx, b.projection, turn)
		defer turn.value.Store(nil)
		ports, err = prepare(scope, catalog, policy, chat, rooms)
		h := ports.Host
		env := p.Pins.Environment
		base := turn.value.Swap(nil)
		if err != nil || base == nil || ports.Close == nil || h.ChatDB != chat || ports.Rooms.Rooms.Primary != rooms || ports.Rooms.Rooms.Environment != env || h.Consume == nil ||
			h.Services.CallHost != nil || h.Services.CallRows != nil || ports.Rooms.Calls != nil || !chatContextLive(ctx) {
			return ports, errChatUnavailable
		}
		life, cancel := context.WithCancel(ctx)
		closePorts := ports.Close
		var unsubscribe, release func()
		var lost <-chan struct{}
		var closed atomic.Bool
		ports.Close = func() {
			if !closed.CompareAndSwap(false, true) {
				return
			}
			mu.Lock()
			active, pool, live = nil, nil, nil
			mu.Unlock()
			defer retireCallBinding(release)
			defer retireCallBinding(closePorts)
			defer retireCallBinding(unsubscribe)
			cancel()
		}
		lost, release, err = b.Acquire(life, env)
		if err != nil || release == nil || lost == nil {
			return ports, errChatUnavailable
		}
		current := func() (ok bool) {
			defer func() {
				if recover() != nil {
					ok = false
				}
			}()
			if closed.Load() || !chatContextLive(life) || !p.Current() || closed.Load() {
				return false
			}
			select {
			case <-p.Revoked:
				return false
			case <-lost:
				return false
			default:
				return chatContextLive(life) && !closed.Load()
			}
		}
		if !current() {
			return ports, errChatUnavailable
		}
		go func() {
			select {
			case <-lost:
				cancel()
			case <-p.Revoked:
				cancel()
			case <-life.Done():
			}
		}()
		key, err := b.Key(life, env)
		defer clear(key)
		if err != nil || !current() {
			clear(key)
			return ports, errChatUnavailable
		}
		authority, err := inbox.NewProjectedCallAuthority(life, chat, env, key, b.Control, current, base)
		clear(key)
		if err != nil || authority == nil || !authority.UsesCallBase(base) {
			return ports, errChatUnavailable
		}
		rows := authority.Rows()
		serving := func() bool {
			return rows != nil && authority.Rows() == rows && authority.UsesCallBase(base) && authority.Rows() == rows
		}
		host, err := m4flow.NewNativeHost(rows, h.PublicOrigin, h.Consume, b.Device, b.Hold)
		if err != nil || !serving() {
			return ports, errChatUnavailable
		}
		unsubscribe, err = b.Register(life, authority, issueCallControl(chat, rows, serving))
		if err != nil || unsubscribe == nil || !serving() {
			return ports, errChatUnavailable
		}
		ports.Host.Services.CallRows = rows
		ports.Host.Services.CallHost = host
		ports.Rooms.Calls = authority
		mu.Lock()
		active, pool, live = authority, chat, serving
		mu.Unlock()
		return ports, nil
	}
	p.Provide = func(ctx context.Context, catalog *r.CatalogTrust, chat *sql.DB) (ChatConnectors, error) {
		mu.Lock()
		authority, db, current := active, pool, live
		mu.Unlock()
		if authority == nil || db != chat || current == nil || !current() || !chatContextLive(ctx) || provide == nil {
			return ChatConnectors{}, errChatUnavailable
		}
		connectors, err := provide(ctx, catalog, chat)
		if err != nil || connectors.Resolve != nil || !current() || !chatContextLive(ctx) {
			return connectors, errChatUnavailable
		}
		connectors.Resolve = authority.Rows().ResolveTransport
		return connectors, nil
	}
	return ChatAcquirer(p)
}
