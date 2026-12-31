package host

import (
	"context"
	"errors"
	"strings"
	"time"
	"unicode"

	"github.com/aws/aws-sdk-go-v2/aws"
)

// sessionProvider accepts credentials only from an external broker. Use role-based
// short-lived credentials for SES Singapore and an isolated bucket-scoped
// temporary session for R2. Keep separate providers per service, environment
// and capability. The broker must verify principal identity, origin and
// permissions. A signature alone does not prove identity.
type sessionProvider struct {
	fetch    func(context.Context) (aws.Credentials, error)
	current  func(context.Context) bool
	lifetime time.Duration
}

func temporarySession(fetch func(context.Context) (aws.Credentials, error), current func(context.Context) bool, lifetime time.Duration) (aws.CredentialsProvider, error) {
	if fetch == nil || current == nil || lifetime <= time.Minute || lifetime > time.Hour {
		return nil, errors.New("invalid temporary session configuration")
	}
	return &sessionProvider{fetch: fetch, current: current, lifetime: lifetime}, nil
}

func (p *sessionProvider) Retrieve(ctx context.Context) (aws.Credentials, error) {
	denied := errors.New("temporary session unavailable")
	if p == nil || p.fetch == nil || p.current == nil || p.lifetime <= time.Minute || p.lifetime > time.Hour || ctx == nil {
		return aws.Credentials{}, denied
	}
	deadline, bounded := ctx.Deadline()
	live := func() bool {
		return bounded && ctx.Err() == nil && time.Now().Before(deadline)
	}
	if !live() || !p.current(ctx) || !live() {
		return aws.Credentials{}, denied
	}
	creds, err := p.fetch(ctx)
	if !live() || !p.current(ctx) || err != nil || !creds.CanExpire {
		return aws.Credentials{}, denied
	}
	for _, field := range []string{creds.AccessKeyID, creds.SecretAccessKey, creds.SessionToken} {
		if field == "" || strings.IndexFunc(field, func(r rune) bool {
			return unicode.IsSpace(r) || unicode.IsControl(r)
		}) >= 0 {
			return aws.Credentials{}, denied
		}
	}
	now := time.Now()
	if !live() || !creds.Expires.After(now.Add(30*time.Second)) || creds.Expires.After(now.Add(p.lifetime)) {
		return aws.Credentials{}, denied
	}
	return aws.Credentials{
		AccessKeyID:     creds.AccessKeyID,
		SecretAccessKey: creds.SecretAccessKey,
		SessionToken:    creds.SessionToken,
		CanExpire:       true,
		Expires:         creds.Expires,
	}, nil
}
