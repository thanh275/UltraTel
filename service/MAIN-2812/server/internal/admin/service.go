// Package admin implements the private control plane. No listener is started here.
package admin

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

var (
	invalid   = errors.New("invalid")
	denied    = errors.New("denied")
	conflict  = errors.New("conflict")
	missing   = errors.New("unavailable")
	token     = regexp.MustCompile(`^[A-Za-z0-9_-]{1,96}$`)
	operation = regexp.MustCompile(`^[a-f0-9]{32}$`)
)

const maxSafe = 9007199254740991
const cookieName = "__Host-UltraTelOwner"

// Auth is a server-side port, never populated by client claims. Enter and StepUp
// require active phishing-resistant verification on the paired Mac. Recheck
// verifies the private tunnel, live session, revocation and device on each call.
// StepUp must consume a fresh single-use approval for exactly binding.
type Auth interface {
	Enter(context.Context, string, string) (Session, error)
	Recheck(context.Context, string, string) (Session, error)
	StepUp(context.Context, string, string, string) (Approval, error)
	Exit(context.Context, string, string) error
}
type Session struct {
	Owner, Mac, Handle, Environment string
	Issued, Expires                 time.Time
	Paired, Private, MFA            bool
}
type Approval struct {
	Session Session
	Binding string
	At      time.Time
}
type Service struct {
	DB                                    *sql.DB
	Owner, MacSHA256, Environment, Origin string
	Auth                                  Auth
	Trust                                 Trust
	Fences                                Fences
}

func digest(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
func binding(v any) (string, error) {
	b, e := json.Marshal(v)
	if e != nil {
		return "", invalid
	}
	return digest(b), nil
}
func (s Service) peer(r *http.Request) bool {
	t := r.TLS
	if t == nil || !t.HandshakeComplete || t.Version < tls.VersionTLS13 || len(t.PeerCertificates) == 0 || t.PeerCertificates[0] == nil || len(t.VerifiedChains) == 0 || len(t.VerifiedChains[0]) == 0 || t.VerifiedChains[0][0] == nil || !t.VerifiedChains[0][0].Equal(t.PeerCertificates[0]) || digest(t.PeerCertificates[0].Raw) != s.MacSHA256 {
		return false
	}
	return token.MatchString(s.Owner) && token.MatchString(s.Environment) && s.Auth != nil && s.DB != nil && r.Host != "" && "https://"+r.Host == s.Origin
}
func (s Service) valid(a Session, at time.Time) bool {
	return a.Owner == s.Owner && a.Mac == s.MacSHA256 && a.Environment == s.Environment && a.Paired && a.Private && a.MFA && len(a.Handle) >= 32 && token.MatchString(a.Handle) && !a.Issued.After(at) && a.Expires.After(at) && a.Expires.Sub(a.Issued) <= 10*time.Minute
}
func (s Service) session(r *http.Request) (Session, error) {
	cookies := r.CookiesNamed(cookieName)
	if len(cookies) != 1 || len(cookies[0].Value) < 32 || !token.MatchString(cookies[0].Value) {
		return Session{}, denied
	}
	a, e := s.Auth.Recheck(r.Context(), s.MacSHA256, cookies[0].Value)
	if e != nil || a.Handle != cookies[0].Value || !s.valid(a, time.Now()) {
		return Session{}, denied
	}
	return a, nil
}
func respond(w http.ResponseWriter, v any, e error) {
	code := 200
	if e != nil {
		switch e {
		case denied:
			code = 403
		case invalid:
			code = 400
		case conflict:
			code = 409
		default:
			code = 503
			e = missing
		}
		v = map[string]string{"error": e.Error()}
	}
	b, err := json.Marshal(v)
	if err != nil {
		code = 503
		b = []byte(`{"error":"unavailable"}`)
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_, _ = w.Write(b)
}

// Reject duplicate names, aliases and nulls. Only flat objects cross this boundary.
func decode(r *http.Request, v any) error {
	b, e := io.ReadAll(io.LimitReader(r.Body, 16385))
	if e != nil || len(b) > 16384 || !utf8.Valid(b) {
		return invalid
	}
	d := json.NewDecoder(bytes.NewReader(b))
	t, e := d.Token()
	if e != nil || t != json.Delim('{') {
		return invalid
	}
	keys := map[string]bool{}
	for d.More() {
		k, e := d.Token()
		key, ok := k.(string)
		if e != nil || !ok || keys[key] {
			return invalid
		}
		keys[key] = true
		x, e := d.Token()
		if _, nested := x.(json.Delim); nested || e != nil || x == nil {
			return invalid
		}
	}
	d = json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(v) != nil || d.Decode(new(any)) != io.EOF {
		return invalid
	}
	raw, _ := json.Marshal(v)
	var canonical map[string]any
	if json.Unmarshal(raw, &canonical) != nil {
		return invalid
	}
	for k := range keys {
		if _, ok := canonical[k]; !ok {
			return invalid
		}
	}
	return nil
}
func headers(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'self'; img-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
}

func unambiguousURL(r *http.Request) bool {
	u := r.URL
	return u != nil && !u.ForceQuery && u.Fragment == "" && u.RawFragment == "" && u.RawPath == "" && u.User == nil && u.Opaque == "" && !strings.Contains(r.RequestURI, "#")
}

func exactHeader(h http.Header, name, want string) bool {
	values := h.Values(name)
	return len(values) == 1 && values[0] == want
}

// Private must be mounted ONLY on the dedicated mTLS listener. The asset FS is
// allowlisted explicitly. It contains the login shell but no session information.
func (s Service) Private(assets http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		headers(w)
		if !s.peer(r) || !unambiguousURL(r) || r.URL.RawQuery != "" {
			respond(w, nil, denied)
			return
		}
		if r.Method == "GET" && assets != nil {
			switch r.URL.Path {
			case "/", "/styles.css", "/UltraTel-A.svg", "/app.js", "/policy.js", "/labels.js":
				assets.ServeHTTP(w, r)
				return
			}
		}
		_, encoded := r.Header["Content-Encoding"]
		if r.Method != "POST" || encoded || !exactHeader(r.Header, "Origin", s.Origin) || !exactHeader(r.Header, "Sec-Fetch-Site", "same-origin") || !exactHeader(r.Header, "X-Admin-Intent", "owner") || !exactHeader(r.Header, "Content-Type", "application/json") {
			respond(w, nil, denied)
			return
		}
		v, e := s.route(w, r)
		respond(w, v, e)
	})
}
func setCookie(w http.ResponseWriter, value string, expires time.Time) {
	c := http.Cookie{Name: cookieName, Value: value, Path: "/", Expires: expires, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode}
	if value == "" {
		c.MaxAge = -1
	}
	http.SetCookie(w, &c)
}
func (s Service) route(w http.ResponseWriter, r *http.Request) (any, error) {
	ctx := r.Context()
	path := r.URL.Path
	if path == "/admin/v1/session" {
		if decode(r, &struct{}{}) != nil {
			return nil, invalid
		}
		a, e := s.Auth.Enter(ctx, s.MacSHA256, s.Environment)
		if e != nil || !s.valid(a, time.Now()) {
			return nil, denied
		}
		setCookie(w, a.Handle, a.Expires)
		return map[string]any{"environment": s.Environment, "expires": a.Expires}, nil
	}
	a, e := s.session(r)
	if e != nil {
		return nil, e
	}
	switch path {
	case "/admin/v1/logout":
		if decode(r, &struct{}{}) != nil {
			return nil, invalid
		}
		setCookie(w, "", time.Unix(1, 0))
		if s.Auth.Exit(ctx, s.MacSHA256, a.Handle) != nil {
			return nil, missing
		}
		return map[string]bool{"closed": true}, nil
	case "/admin/v1/query":
		var q Query
		if decode(r, &q) != nil {
			return nil, invalid
		}
		page, e := s.query(ctx, q)
		if e != nil {
			return nil, e
		}
		if next, e := s.session(r); e != nil || next != a {
			return nil, denied
		}
		return page, nil
	case "/admin/v1/preview", "/admin/v1/actions":
		var x Command
		if decode(r, &x) != nil || len(r.Header.Values("Idempotency-Key")) != 1 {
			return nil, invalid
		}
		id := r.Header.Get("Idempotency-Key")
		if !operation.MatchString(id) {
			return nil, invalid
		}
		answer, err := s.execute(ctx, a, id, x, path == "/admin/v1/actions")
		if err != nil {
			return nil, err
		}
		if fresh, err := s.session(r); err != nil || fresh != a {
			return nil, denied
		}
		return answer, nil
	default:
		return nil, invalid
	}
}

// Public is an independent handler; never delegate a miss to Private.
func (s Service) Public() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		headers(w)
		if !unambiguousURL(r) || r.URL.Path != "/v1/public-policy" || r.Method != "GET" {
			respond(w, nil, invalid)
			return
		}
		q, e := url.ParseQuery(r.URL.RawQuery)
		p := q.Get("platform")
		if e != nil || len(q) != 1 || len(q["platform"]) != 1 || !platform(p) || strings.TrimSpace(p) != p || r.URL.RawQuery != q.Encode() {
			respond(w, nil, invalid)
			return
		}
		c, e := s.load(r.Context(), s.DB, false)
		if e != nil {
			respond(w, nil, missing)
			return
		}
		v, e := s.public(r.Context(), c, p)
		respond(w, v, e)
	})
}
