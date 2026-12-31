// Package m5runtime binds D1 to separate HTTPS servers. Importing it never
// opens a socket. Only a provisioned supervisor may call the Serve methods.
package m5runtime

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"ultratel.local/chat/internal/admin"
	"ultratel.local/chat/internal/m3flow"
)

var unavailable = errors.New("D1 unavailable")
var label = regexp.MustCompile(`^[A-Za-z0-9_-]{1,96}$`)
var digest = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Six assets only. Read into memory and verify once; no live directory serving.
func ownerAssets(root fs.FS) (http.Handler, error) {
	if root == nil {
		return nil, unavailable
	}
	pins := map[string]string{
		"UltraTel-A.svg": "f39c2dc12713ec4b0251889dbb0f16c5eb2cc1c56df0412443e05e309a85e85d",
		"app.js":         "298dc1f40e272ff5f969a6b92ff4952b21bb32f032726866fe6ad0083ccba4f4",
		"index.html":     "5a8fefbccb81f90972a9ac91b1b983c686cbaaae184138a77a1cbb207c7db581",
		"labels.js":      "bcaece3a507fdb36483e4d51302351451b83cb27adace7c9e08bc0ef24b047f2",
		"policy.js":      "cdfe34e64c8c4a70919b9df591fd49effa079c6b3b76bd76609348139f1e44a3",
		"styles.css":     "994aa8beb6ca94201f4f8875efd385c9a371d3bf79f467275631713a17d63b98",
	}
	type asset struct {
		data []byte
		mime string
	}
	data := make(map[string]asset, len(pins))
	for name, want := range pins {
		f, e := root.Open(name)
		if e != nil {
			return nil, unavailable
		}
		b, e := io.ReadAll(io.LimitReader(f, 1<<20))
		closeErr := f.Close()
		sum := sha256.Sum256(b)
		if e != nil || closeErr != nil || hex.EncodeToString(sum[:]) != want {
			return nil, unavailable
		}
		path, mime := "/"+name, "text/javascript; charset=utf-8"
		switch name {
		case "index.html":
			path, mime = "/", "text/html; charset=utf-8"
		case "styles.css":
			mime = "text/css; charset=utf-8"
		case "UltraTel-A.svg":
			mime = "image/svg+xml"
		}
		data[path] = asset{b, mime}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a, ok := data[r.URL.Path]
		if !ok || r.Method != http.MethodGet {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", a.mime)
		w.Header().Set("Content-Length", strconv.Itoa(len(a.data)))
		_, _ = w.Write(a.data)
	}), nil
}

func origin(s string) (*url.URL, error) {
	u, e := url.Parse(s)
	if e != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Host != strings.ToLower(u.Host) || s != "https://"+u.Host || strings.Contains(u.Host, "%") || strings.HasSuffix(u.Host, ":") {
		return nil, unavailable
	}
	if u.Port() != "" {
		p, e := strconv.Atoi(u.Port())
		if e != nil || p < 1 || p > 65535 {
			return nil, unavailable
		}
	}
	return u, nil
}

// Separate entry points, handlers, identities, origin and leaf certificate.
// Supervisor supplies a private tunnel endpoint on loopback, never a wildcard.
type Channel struct {
	Service      admin.Service
	PublicOrigin string
}

func (c Channel) check() (*url.URL, *url.URL, error) {
	a, e := origin(c.Service.Origin)
	b, e2 := origin(c.PublicOrigin)
	if e != nil || e2 != nil || strings.EqualFold(a.Hostname(), b.Hostname()) || !label.MatchString(c.Service.Environment) || c.Service.Trust == nil || c.Service.DB == nil {
		return nil, nil, unavailable
	}
	return a, b, nil
}
func certConfig(server tls.Certificate, head, other *url.URL) (*tls.Config, error) {
	if server.PrivateKey == nil || len(server.Certificate) == 0 {
		return nil, unavailable
	}
	leaf, e := x509.ParseCertificate(server.Certificate[0])
	now := time.Now()
	if e != nil || now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) || leaf.VerifyHostname(head.Hostname()) != nil || leaf.VerifyHostname(other.Hostname()) == nil {
		return nil, unavailable
	}
	server.Leaf = leaf
	return &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{server}, SessionTicketsDisabled: true, NextProtos: []string{"http/1.1"}}, nil
}

func runTLS(ctx context.Context, addr string, head *url.URL, conf *tls.Config, h http.Handler) error {
	return runLimitedTLS(ctx,addr,head,conf,h,16384)
}

func runLimitedTLS(ctx context.Context, addr string, head *url.URL, conf *tls.Config, h http.Handler, limit int64) error {
	ep, e := netip.ParseAddrPort(addr)
	if e != nil || ep.Port() < 1 || ep.Addr().Zone() != "" || !ep.Addr().IsLoopback() || ep.String() != addr || ctx.Err() != nil {
		return unavailable
	}
	listener, e := net.ListenTCP("tcp", net.TCPAddrFromAddrPort(ep))
	if e != nil {
		return unavailable
	}
	defer listener.Close()
	guarded := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
		if ctx.Err() != nil || r.Host != head.Host || r.TLS == nil || !strings.EqualFold(r.TLS.ServerName, head.Hostname()) || r.URL.IsAbs() || r.URL.ForceQuery || r.URL.RawPath != "" || r.ContentLength > limit || len(r.TransferEncoding) > 0 || r.Header.Get("Content-Encoding") != "" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		for _, k := range []string{"Origin", "X-Admin-Intent", "Sec-Fetch-Site", "Content-Type", "Idempotency-Key"} {
			if len(r.Header.Values(k)) > 1 {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
		}
		r.Body = http.MaxBytesReader(w, r.Body, limit)
		h.ServeHTTP(w, r)
	})
	srv := &http.Server{Handler: guarded, TLSConfig: conf, MaxHeaderBytes: 16384, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 20 * time.Second, IdleTimeout: 30 * time.Second, ErrorLog: log.New(io.Discard, "", 0), BaseContext: func(net.Listener) context.Context { return ctx }}
	stop := context.AfterFunc(ctx, func() { _ = srv.Close() })
	defer stop()
	defer srv.Close()
	e = srv.ServeTLS(listener, "", "")
	if errors.Is(e, http.ErrServerClosed) && ctx.Err() != nil {
		return ctx.Err()
	}
	return unavailable
}

func (c Channel) ServeOwner(ctx context.Context, addr string, key tls.Certificate, macCA *x509.CertPool, root fs.FS) error {
	a, b, e := c.check()
	s := c.Service
	if e != nil || macCA == nil || !label.MatchString(s.Owner) || !digest.MatchString(s.MacSHA256) || s.Auth == nil || s.Fences == nil {
		return unavailable
	}
	conf, e := certConfig(key, a, b)
	if e != nil {
		return e
	}
	conf.ClientAuth = tls.RequireAndVerifyClientCert
	conf.ClientCAs = macCA.Clone()
	conf.VerifyConnection = func(st tls.ConnectionState) error {
		if len(st.VerifiedChains) == 0 || len(st.PeerCertificates) == 0 || st.PeerCertificates[0].IsCA || !strings.EqualFold(st.ServerName, a.Hostname()) {
			return unavailable
		}
		sum := sha256.Sum256(st.PeerCertificates[0].Raw)
		if hex.EncodeToString(sum[:]) != s.MacSHA256 {
			return unavailable
		}
		return nil
	}
	h, e := ownerAssets(root)
	if e != nil {
		return e
	}
	if e = CheckDB(ctx, s, true); e != nil {
		return e
	}
	return runTLS(ctx, addr, a, conf, s.Private(h))
}

// A separate process may be given a read-only service, no owner secrets or assets.
func (c Channel) ServePolicy(ctx context.Context, addr string, key tls.Certificate) error {
	a, b, e := c.check()
	s := c.Service
	if e != nil || s.Auth != nil || s.Fences != nil || s.Owner != "" || s.MacSHA256 != "" {
		return unavailable
	}
	conf, e := certConfig(key, b, a)
	if e != nil {
		return e
	}
	if e = CheckDB(ctx, s, false); e != nil {
		return e
	}
	policy := s.Public()
	bootstrap := s.Bootstrap()
	return runTLS(ctx, addr, b, conf, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.RequestURI == "/health/live" && r.URL.Path == "/health/live" &&
			r.URL.RawQuery == "" && !r.URL.ForceQuery && r.ContentLength == 0 && len(r.TransferEncoding) == 0 &&
			len(r.Header.Values("Authorization")) == 0 && len(r.Header.Values("Cookie")) == 0 &&
			len(r.Header.Values("Proxy-Authorization")) == 0 && ctx.Err() == nil && r.Context().Err() == nil {
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if r.URL.Path == "/v1/bootstrap" {
			bootstrap.ServeHTTP(w, r)
			return
		}
		if r.Method != http.MethodGet || r.URL.Path != "/v1/public-policy" || r.ContentLength != 0 || len(r.Header.Values("Authorization"))+len(r.Header.Values("Cookie")) != 0 {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		policy.ServeHTTP(w, r)
	}))
}

// A separate private upstream. Never mount the M2 handler on the owner or
// read-only policy server and never reuse the D1 database connection pool.
func (c Channel) ServeM2(ctx context.Context, addr string, key tls.Certificate, api m3flow.M2API) error {
	owner, public, err := c.check()
	if err!=nil || api.DB==nil || api.DB==c.Service.DB || api.Authority==nil ||
		api.Authority.Environment()!=c.Service.Environment || c.Service.Auth!=nil ||
		c.Service.Fences!=nil || c.Service.Owner!="" || c.Service.MacSHA256!="" { return unavailable }
	conf,err:=certConfig(key,public,owner); if err!=nil { return err }
	return runLimitedTLS(ctx,addr,public,conf,http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
		if from:=r.Header.Get("Origin"); from!="" && from!="https://"+public.Host {
			w.WriteHeader(http.StatusForbidden); return
		}
		api.ServeHTTP(w,r)
	}),1048576)
}
