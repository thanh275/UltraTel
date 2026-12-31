package m5runtime

import (
	"context"
	"crypto/tls"
	"net/http"
	"strings"
	"time"

	"ultratel.local/chat/internal/m3flow"
	"ultratel.local/chat/internal/m4flow"
	"ultratel.local/chat/internal/rtc"
	"ultratel.local/chat/internal/storage"
)

type ChatServices struct {
	WebOrigin  string
	Events     http.Handler
	Gateway    *storage.PrivateGateway
	Zone       string
	Lock       m3flow.LockReadDomain
	ObjectHost m3flow.ObjectHost
	Entry      m3flow.EntryRoutes
	Private    m3flow.PrivateRoutes
	Finish     m3flow.FinishSnapshot
	CallRows   m4flow.CallRows
	Feed       m4flow.TransportFeed
	Adapter    TrackAdapter
	Resolver   rtc.TransportResolver
	CallHost   m4flow.CallHost
}

func (p ChatServices) configuredWithoutFeed() bool {
	return strings.TrimSpace(p.WebOrigin) != "" && !nilChatPort(p.Events) && p.Entry.WebOrigin == "" &&
		p.Entry.Admit != nil && p.Private.Configured() && p.Finish != nil &&
		!nilChatPort(p.ObjectHost) && p.Gateway != nil && strings.TrimSpace(p.Zone) != "" &&
		!nilChatPort(p.Lock) && !nilChatPort(p.CallRows) && !nilChatPort(p.Adapter) &&
		!nilChatPort(p.Resolver) && !nilChatPort(p.CallHost)
}

// ServeChat binds the private chat upstream for a provisioned supervisor.
func (c Channel) ServeChat(ctx context.Context, addr string, key tls.Certificate, api m3flow.M2API, ports ChatServices) error {
	if !ports.configuredWithoutFeed() || nilChatPort(ports.Feed) || nilChatPort(ctx) || ctx.Err() != nil {
		return unavailable
	}
	owner, public, err := c.check()
	if err != nil || !chatWebValid(ports.WebOrigin, c.PublicOrigin, c.Service.Origin) ||
		api.DB == nil || api.DB == c.Service.DB || api.Authority == nil ||
		c.Service.Auth != nil || c.Service.Fences != nil || c.Service.Owner != "" || c.Service.MacSHA256 != "" {
		return unavailable
	}
	catalog, ok := c.Service.Trust.(*CatalogTrust)
	if !ok || catalog == nil || catalog.environment == "" || catalog.environment != c.Service.Environment || !catalog.validAt(time.Now()) {
		return unavailable
	}
	conf, err := certConfig(key, public, owner)
	if err != nil {
		return err
	}
	api, err = m3flow.WithObjectReads(api, ports.Gateway, ports.Zone, ports.Lock)
	if err != nil || api.Authority.Environment() != c.Service.Environment {
		return unavailable
	}
	host, err := m3flow.WithFinishGuard(ports.ObjectHost, ports.Gateway, ports.Finish)
	if err != nil {
		return err
	}
	f := quotaFence{db: api.DB, catalog: catalog, environment: c.Service.Environment}
	media, err := m3flow.NewMediaHTTP(api, f.objects(host))
	if err != nil {
		return err
	}
	if ctx.Err() != nil {
		return unavailable
	}
	ledger, unsubscribe, err := m4flow.NewSQLCalls(api.DB, ports.CallRows, ports.Feed, ports.Adapter, ports.Resolver)
	if unsubscribe != nil {
		defer unsubscribe()
	}
	if err != nil {
		return err
	}
	calls, err := m4flow.NewCallHTTP(ledger, ports.CallHost)
	if err != nil {
		return err
	}
	stopTracks, err := bindChatTracks(ctx, ports.Adapter, ledger, catalog, c.Service.Environment)
	if stopTracks != nil {
		defer stopTracks()
	}
	if err != nil {
		return unavailable
	}
	ports.Entry.WebOrigin = ports.WebOrigin
	return runLimitedTLS(ctx, addr, public, conf, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(r.Header.Values("X-Admin-Intent")) != 0 || len(r.Header.Values("Proxy-Authorization")) != 0 {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if r.URL.Path == "/v1/events" {
			ports.Events.ServeHTTP(w, r)
			return
		}
		if len(r.Header.Values("Upgrade")) != 0 || strings.HasPrefix(r.URL.Path, "/v1/events/") {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if !allowChatWeb(w, r, ports.WebOrigin, c.PublicOrigin) {
			return
		}
		if api.TryEntry(w, r, c.PublicOrigin, ports.Entry) {
			return
		}
		for name := range r.Header {
			switch strings.ToLower(name) {
			case "x-flow-proof", "x-operation-proof":
				w.WriteHeader(http.StatusForbidden)
				return
			}
		}
		path := r.URL.Path
		if path == "/v1/calls" || strings.HasPrefix(path, "/v1/calls/") ||
			path == "/v1/rooms" || strings.HasPrefix(path, "/v1/rooms/") {
			calls.ServeHTTP(w, r)
			return
		}
		if len(r.Header.Values("X-Call-Leg")) != 0 || len(r.Header.Values("X-Ring-Proof")) != 0 {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if api.TryPrivate(w, r, ports.Private) {
			return
		}
		media.ServeHTTP(w, r)
	}), 1048576)
}
