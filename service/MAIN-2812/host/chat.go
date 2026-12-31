package host

import (
	"context"
	"errors"
	"reflect"
	"time"

	"ultratel.local/chat/internal/m3flow"
	inbox "ultratel.local/chat/m5inbox"
	r "ultratel.local/chat/m5runtime"
)

var errChatUnavailable = errors.New("chat unavailable")

// ChatProcess is immutable supervisor configuration. Pin the catalog independently
// of its signed contents. Close Revoked immediately on loss of authority.
// Bind must honor cancellation and return Close even on partial failure, or
// release all acquired resources itself before returning an error.
type ChatProcess struct {
	Environment string
	Origins     Origins
	CatalogPin  r.CatalogPin
	Catalog     []byte
	Signature   []byte
	Bind        func(context.Context, *r.CatalogTrust) (ChatPorts, error)
	Revoked     <-chan struct{}
}

// ChatPorts belongs exclusively to one run. The supervisor must provision
// authorized, least-privilege providers, a separate restricted room connector
// and a loopback TLS listener with verified certificates. Providers must fence
// authority and revocation through commit or handoff and enforce idempotency.
// Serve must honor its exact context, verify fresh single-use A3 proof for each
// operation, payload, ticket, environment and deadline, and recheck authority
// at handoff. Never expose or retain commands. Close releases all resources.
type ChatPorts struct {
	Host       r.ChatHost
	Routes     m3flow.EntryRoutes
	Enrollment inbox.EnrollmentWriter
	Deliveries r.ChatDeliveries
	Next       r.ChatNext
	Rooms      inbox.RoomDelivery
	Serve      func(context.Context, inbox.EntryCommands) error
	Close      func()
}

func chatContextLive(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	v := reflect.ValueOf(ctx)
	switch v.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		if v.IsNil() {
			return false
		}
	}
	if ctx.Done() == nil || ctx.Err() != nil {
		return false
	}
	deadline, bounded := ctx.Deadline()
	return !bounded || time.Now().Before(deadline)
}

// RunChat supervises one private chat process without automatic restart.
func RunChat(ctx context.Context, p ChatProcess) (result error) {
	if !chatContextLive(ctx) || p.Bind == nil || p.Revoked == nil ||
		p.Origins.Validate(p.Environment) != nil || p.CatalogPin.Environment != p.Environment ||
		p.Origins.Owner != "https://"+p.CatalogPin.OwnerHost {
		return errChatUnavailable
	}
	select {
	case <-p.Revoked:
		return errChatUnavailable
	default:
	}

	child, cancel := context.WithCancel(ctx)
	joined := make(chan struct{})
	var revoked bool
	go func() {
		defer close(joined)
		select {
		case <-p.Revoked:
			revoked = true
			cancel()
		case <-child.Done():
		}
	}()
	var ports ChatPorts
	defer func() {
		cancel()
		<-joined
		if ports.Close != nil {
			ports.Close()
		}
		if revoked || !chatContextLive(ctx) {
			result = errChatUnavailable
		}
		select {
		case <-p.Revoked:
			result = errChatUnavailable
		default:
		}
	}()
	live := func() bool {
		select {
		case <-p.Revoked:
			cancel()
			return false
		default:
			return chatContextLive(child)
		}
	}

	catalog, err := r.LoadCatalog(p.CatalogPin, p.Catalog, p.Signature)
	if err != nil || catalog == nil || !live() {
		return errChatUnavailable
	}
	ports, err = p.Bind(child, catalog)
	h := ports.Host
	rooms := ports.Rooms.Rooms
	if err != nil || ports.Close == nil || ports.Serve == nil || ports.Next == nil ||
		ports.Routes.Admit == nil || h.OwnerOrigin != p.Origins.Owner || h.PublicOrigin != p.Origins.API ||
		h.Catalog != catalog || h.PolicyDB == nil || h.ChatDB == nil || h.PolicyDB == h.ChatDB ||
		rooms.Primary == nil || rooms.Primary == h.PolicyDB || rooms.Primary == h.ChatDB ||
		ports.Enrollment.Primary != h.ChatDB || ports.Enrollment.Environment != p.Environment ||
		ports.Deliveries.Environment != p.Environment || rooms.Environment != p.Environment || !live() {
		return errChatUnavailable
	}
	if err := inbox.RunEntryServices(child, h, p.Environment, ports.Routes, ports.Enrollment,
		ports.Deliveries, ports.Next, ports.Rooms, ports.Serve); err != nil || !live() {
		return errChatUnavailable
	}
	return nil
}
