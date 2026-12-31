package m5runtime

import (
	"context"
	"crypto/tls"
	"database/sql"
	"reflect"
	"time"

	"ultratel.local/chat/internal/alerts"
	"ultratel.local/chat/internal/m3flow"
	"ultratel.local/chat/internal/m4flow"
)

// ChatHost runs one provisioned private chat worker. The trusted supervisor
// owns its dependencies exclusively, keeps them immutable after construction
// and cancels Run on revocation. Share only Feed.Attach with the trusted
// transport. Never reuse the host or its feed for another worker.
type ChatHost struct {
	OwnerOrigin  string
	PublicOrigin string
	Addr         string
	TLS          tls.Certificate
	Catalog      *CatalogTrust
	PolicyDB     *sql.DB
	ChatDB       *sql.DB
	Consume      m3flow.ConsumeSession
	Load         m3flow.LockSession
	Replay       m3flow.CheckReplay
	Open         m3flow.OpenDomain
	Verify       alerts.VerifyHandle
	Services     ChatServices
	Feed         *m4flow.ChannelFeed
	ownedFeed    *m4flow.ChannelFeed
}

func NewChatHost(h ChatHost) (*ChatHost, error) {
	if h.Services.Feed != nil || h.Feed != nil || h.ownedFeed != nil || !h.Services.configuredWithoutFeed() {
		return nil, unavailable
	}
	h.Feed = m4flow.NewChannelFeed()
	h.ownedFeed = h.Feed
	return &h, nil
}

func nilChatPort(port any) bool {
	if port == nil {
		return true
	}
	v := reflect.ValueOf(port)
	switch v.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return v.IsNil()
	}
	return false
}

func (h *ChatHost) Run(ctx context.Context) error {
	if nilChatPort(ctx) || ctx.Done() == nil {
		return unavailable
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if h == nil || !h.Catalog.validAt(time.Now()) || h.PolicyDB == nil || h.ChatDB == nil ||
		h.PolicyDB == h.ChatDB || h.Feed == nil || h.Feed != h.ownedFeed || h.Services.Feed != nil ||
		h.Consume == nil || h.Load == nil || h.Replay == nil || h.Open == nil || h.Verify == nil ||
		!h.Services.configuredWithoutFeed() || nilChatPort(h.TLS.PrivateKey) {
		return unavailable
	}
	channel, err := PolicyChannel(h.PolicyDB, h.OwnerOrigin, h.PublicOrigin, h.Catalog)
	if err != nil || h.Catalog.environment == "" || h.Catalog.environment != channel.Service.Environment {
		return unavailable
	}
	// The chat transaction needs approved restricted access for locked quota
	// reads. Missing authority fails closed.
	f := quotaFence{db: h.ChatDB, catalog: h.Catalog, environment: channel.Service.Environment}
	api, err := m3flow.NewDomainAPI(h.ChatDB, channel.Service.Environment, channel.PublicOrigin, h.Consume, h.Load, h.Replay, f.domain(h.Open), h.Verify)
	if err != nil {
		return unavailable
	}
	services := h.Services
	services.Private.Usage = f.usage(services.Private.Usage)
	services.Feed = h.Feed
	worker, cancel := context.WithDeadline(ctx, h.Catalog.until)
	defer cancel()
	err = channel.ServeChat(worker, h.Addr, h.TLS, api, services)
	if parentErr := ctx.Err(); parentErr != nil {
		return parentErr
	}
	if err != nil || worker.Err() != nil {
		return unavailable
	}
	return nil
}
