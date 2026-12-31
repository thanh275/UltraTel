package host

import (
	"context"
	"database/sql"
	"net/http"
	"sync"
	"time"

	"ultratel.local/chat/internal/devices"
)

// EventIdentity is owned independently of the admission context. The native
// supervisor must support concurrent Current calls and channel observation.
// Current checks live rights, including unlocked status for sync. Wake signals
// committed changes in the authorized scope. Revoked closes synchronously on
// any loss of authority or permission. Release is idempotent and nonthrowing.
type EventIdentity struct {
	Ticket        devices.Ticket
	Current       func() bool
	Wake, Revoked <-chan struct{}
	Release       func()
}

// EventVerifier must honor ctx and atomically and durably consume the one-use
// proof for the exact WSS URI, signed grant, operation, cursor, scope, identity
// and trusted expiry. An ambiguous result must never be retried.
type EventVerifier func(context.Context, string, EventGrant) (EventIdentity, error)

func BindEvents(life context.Context, db *sql.DB, origins Origins, verify EventVerifier) (http.Handler, error) {
	environment := origins.Environment
	if !chatContextLive(life) || db == nil || verify == nil || origins.Validate(environment) != nil {
		return nil, errChatUnavailable
	}
	return NewEventChannel(life, origins, environment, func(admission context.Context, g EventGrant) (EventLease, error) {
		if !chatContextLive(admission) || !chatContextLive(life) || g.Environment != environment {
			return EventLease{}, errChatUnavailable
		}
		bounded, finish := context.WithTimeout(admission, 5*time.Second)
		defer finish()
		id, err := verify(bounded, origins.Socket+"/v1/events", g)
		handedOff := false
		defer func() {
			if !handedOff && id.Release != nil {
				id.Release()
			}
		}()
		if err != nil || id.Release == nil || id.Current == nil || id.Wake == nil ||
			id.Revoked == nil || id.Wake == id.Revoked || g.Generation != id.Ticket.Scope.Generation {
			return EventLease{}, errChatUnavailable
		}
		subscription := g.Subscription
		authorized := func(ctx context.Context) bool {
			if !chatContextLive(ctx) || !chatContextLive(life) {
				return false
			}
			select {
			case <-id.Revoked:
				return false
			default:
			}
			if !id.Current() {
				return false
			}
			select {
			case <-id.Revoked:
				return false
			default:
				return chatContextLive(ctx) && chatContextLive(life)
			}
		}
		read := func(ctx context.Context) (eventState, bool) {
			if !authorized(ctx) {
				return eventState{}, false
			}
			state, err := readEventState(ctx, db, environment, subscription, id.Ticket)
			return state, err == nil && authorized(ctx)
		}
		initial, ok := read(bounded)
		if !ok || !chatContextLive(admission) {
			return EventLease{}, errChatUnavailable
		}

		ctx, cancel := context.WithCancel(life)
		changed := make(chan struct{}, 1)
		var workers sync.WaitGroup
		var once sync.Once
		var access sync.RWMutex
		release := func() {
			once.Do(func() {
				cancel()
				workers.Wait()
				access.Lock()
				defer access.Unlock()
				id.Release()
			})
		}
		current := func() bool {
			access.RLock()
			defer access.RUnlock()
			_, ok := read(ctx)
			if !ok {
				cancel()
			}
			return ok
		}
		workers.Add(2)
		go func() {
			defer workers.Done()
			select {
			case <-id.Revoked:
				cancel()
			case <-ctx.Done():
			}
		}()
		go func() {
			defer workers.Done()
			defer cancel()
			defer func() { _ = recover() }()
			ticker := time.NewTicker(15 * time.Second)
			defer ticker.Stop()
			previous := initial
			for {
				wake := false
				select {
				case <-ctx.Done():
					return
				case _, open := <-id.Wake:
					if !open {
						return
					}
					wake = true
				case <-ticker.C:
				}
				state, ok := read(ctx)
				if !ok {
					return
				}
				if wake || state != previous {
					select {
					case <-ctx.Done():
						return
					case changed <- struct{}{}:
					default:
					}
				}
				previous = state
			}
		}()
		handedOff = true
		return EventLease{Current: current, Changed: changed, Revoked: ctx.Done(), Release: release}, nil
	})
}
