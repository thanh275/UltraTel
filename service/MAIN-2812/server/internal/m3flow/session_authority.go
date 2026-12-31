package m3flow

import (
	"bytes"
	"context"
	"database/sql"
	"net/url"
	"regexp"
	"strings"
	"time"

	c "ultratel.local/chat/internal/chatcore"
	d "ultratel.local/chat/internal/devices"
)

type SessionEvidence struct {
	Environment, Method, AbsoluteURI, Bearer, Proof, Key string
	Body                                                 []byte
}

// ConsumeSession MUST verify and consume a one-use A3 device proof against
// every evidence field using trusted time, never OTP. The returned actor must
// bind the verified account, device, session and generation.
type ConsumeSession func(context.Context, SessionEvidence) (c.Actor, error)

type OpenUnit func(context.Context, *sql.Tx) (M2Unit, error)

type sessionAuthority struct {
	sessionLock
	db          *sql.DB
	environment string
	origin      string
	consume     ConsumeSession
	open        OpenUnit
}

var _ M2Authority = (*sessionAuthority)(nil)

var (
	sessionEnvironment = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,96}$`)
	sessionDNSLabel    = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
)

func validSessionOrigin(origin string) bool {
	const prefix = "https://"
	if !strings.HasPrefix(origin, prefix) {
		return false
	}
	host := origin[len(prefix):]
	if len(host) == 0 || len(host) > 253 {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if !sessionDNSLabel.MatchString(label) {
			return false
		}
	}
	return true
}

func NewSessionAPI(db *sql.DB, environment, origin string, consume ConsumeSession, load LockSession, allow CheckReplay, open OpenUnit) (M2API, error) {
	if db == nil || consume == nil || load == nil || allow == nil || open == nil {
		return M2API{}, c.Unavailable
	}
	if !sessionEnvironment.MatchString(environment) || !validSessionOrigin(origin) {
		return M2API{}, c.Invalid
	}
	return M2API{DB: db, Authority: &sessionAuthority{
		sessionLock: sessionLock{load: load, allow: allow},
		db:          db,
		environment: environment,
		origin:      origin,
		consume:     consume,
		open:        open,
	}}, nil
}

func (s *sessionAuthority) Environment() string {
	return s.environment
}

func (s *sessionAuthority) VerifyM2(ctx context.Context, bearer, proof, method, absoluteURI, key string, body []byte) (d.Ticket, error) {
	if s == nil || s.db == nil || s.consume == nil || s.load == nil || s.allow == nil || nilObjectDependency(ctx) || ctx.Err() != nil {
		return d.Ticket{}, c.Unavailable
	}
	switch method {
	case "GET", "POST", "PUT", "PATCH":
	default:
		return d.Ticket{}, c.Denied
	}
	target, matched := strings.CutPrefix(absoluteURI, s.origin)
	if !matched || !validSessionOrigin(s.origin) || !strings.HasPrefix(target, "/v1/") ||
		!privateHeaderValid(bearer, 8192) || !privateHeaderValid(proof, 8192) || strings.ContainsAny(target, "#\\\x00\r\n") {
		return d.Ticket{}, c.Denied
	}
	uri, err := url.ParseRequestURI(target)
	if err != nil || uri.Host != "" || uri.User != nil || uri.IsAbs() || uri.Opaque != "" || uri.ForceQuery ||
		!strings.HasPrefix(uri.Path, "/v1/") || strings.ContainsAny(uri.Path, "\\\x00\r\n") || uri.RequestURI() != target {
		return d.Ticket{}, c.Denied
	}
	for _, part := range strings.Split(uri.Path[1:], "/") {
		if part == "" || part == "." || part == ".." {
			return d.Ticket{}, c.Denied
		}
	}
	if _, err := url.ParseQuery(uri.RawQuery); err != nil {
		return d.Ticket{}, c.Denied
	}
	signedBody := bytes.Clone(body)
	defer clear(signedBody)
	a, err := s.consume(ctx, SessionEvidence{
		Environment: s.environment,
		Method:      method,
		AbsoluteURI: absoluteURI,
		Bearer:      bearer,
		Proof:       proof,
		Key:         key,
		Body:        signedBody,
	})
	if ctx.Err() != nil {
		return d.Ticket{}, c.Unavailable
	}
	if err != nil || !validSession(a) {
		return d.Ticket{}, c.Denied
	}
	// Authenticate and spend the one-use proof before any database access.
	// This short read checks the same ticket, generation and device binding on
	// the primary. Every business transaction must still lock the actor itself.
	binding := a.Registry.Machines[a.Ticket.Scope.Device]
	if binding.Revision == 0 || a.Registry.Owner.Revision == 0 ||
		(!binding.Info.Platform.Mobile() && !binding.Info.Platform.Desktop()) {
		return d.Ticket{}, c.Denied
	}
	check, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	tx, err := s.db.BeginTx(check, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return d.Ticket{}, c.Unavailable
	}
	defer tx.Rollback()
	current, err := s.LockActor(check, tx, a.Ticket)
	if check.Err() != nil {
		return d.Ticket{}, c.Unavailable
	}
	if err != nil || current.Ticket != a.Ticket || current.Key() != a.Key() || current.Registry.Owner.Revision != a.Registry.Owner.Revision {
		return d.Ticket{}, c.Denied
	}
	device := current.Registry.Machines[current.Ticket.Scope.Device]
	if device.Revision != binding.Revision || device.Info.Platform != binding.Info.Platform {
		return d.Ticket{}, c.Denied
	}
	if check.Err() != nil || tx.Commit() != nil || check.Err() != nil {
		return d.Ticket{}, c.Unavailable
	}
	return current.Ticket, nil
}

func (s *sessionAuthority) OpenM2(ctx context.Context, tx *sql.Tx) (M2Unit, error) {
	if s == nil || s.open == nil || ctx == nil || ctx.Err() != nil || tx == nil {
		return nil, c.Unavailable
	}
	unit, err := s.open(ctx, tx)
	if ctx.Err() != nil || err != nil || unit == nil {
		return nil, c.Unavailable
	}
	return unit, nil
}
