package m5runtime

import (
	"context"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"time"
)

// ServeReadiness serves internal readiness probes on a dedicated loopback listener.
func (c Channel) ServeReadiness(ctx context.Context, addr string) error {
	_, _, err := c.check()
	s := c.Service
	if err != nil || s.Auth != nil || s.Fences != nil || s.Owner != "" || s.MacSHA256 != "" {
		return unavailable
	}
	ap, err := netip.ParseAddrPort(addr)
	if err != nil || ap.String() != addr || ap.Port() == 0 || ap.Addr().Zone() != "" {
		return unavailable
	}
	if host := ap.Addr().String(); host != "127.0.0.1" && host != "::1" {
		return unavailable
	}
	if ctx.Err() != nil {
		return nil
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", ap.String())
	if err != nil {
		return err
	}
	probes := make(chan struct{}, 4)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.Method != http.MethodGet || r.URL.Path != "/health/ready" || r.RequestURI != "/health/ready" ||
			r.URL.RawQuery != "" || r.URL.ForceQuery || r.Host != addr || r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		// Allow only ordinary probe headers, excluding credentials, cookies and proxy metadata.
		for name := range r.Header {
			switch http.CanonicalHeaderKey(name) {
			case "Accept", "Accept-Encoding", "Accept-Language", "Cache-Control", "Connection", "Content-Length", "Pragma", "User-Agent":
			default:
				w.WriteHeader(http.StatusNotFound)
				return
			}
		}
		select {
		case probes <- struct{}{}:
			defer func() { <-probes }()
		default:
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		probeCtx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		if err := CheckDB(probeCtx, c.Service, false); err != nil || probeCtx.Err() != nil || ctx.Err() != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 2 * time.Second,
		ReadTimeout:       3 * time.Second,
		WriteTimeout:      3 * time.Second,
		IdleTimeout:       5 * time.Second,
		MaxHeaderBytes:    8 << 10,
		ErrorLog:          log.New(io.Discard, "", 0),
		BaseContext:       func(net.Listener) context.Context { return ctx },
	}
	stop := context.AfterFunc(ctx, func() { _ = srv.Close() })
	defer stop()
	if err := srv.Serve(ln); err != http.ErrServerClosed {
		return err
	}
	return nil
}
