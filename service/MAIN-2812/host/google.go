package host

import (
	"context"
	"errors"
	"os"
	"regexp"
	"time"

	"golang.org/x/oauth2"
)

const firebaseProjectID = "ultratel-app"

var (
	errGoogleSession = errors.New("invalid Google session")
	googleProject    = regexp.MustCompile(`^[a-z][a-z0-9-]{4,28}[a-z0-9]$`)
)

// GoogleSession uses a trusted broker that issues dedicated, metadata-free
// token copies scoped to the requested capability. Callers must keep the
// environment immutable, enforce outbound ACLs and recheck Current throughout
// each request.
type GoogleSession struct {
	Environment, Project string
	Current              func(ctx context.Context, environment, project, capability string) bool
	Issue                func(ctx context.Context, environment, project, capability string) (*oauth2.Token, error)
}

func (g GoogleSession) token(ctx context.Context, environment, capability string) (*oauth2.Token, error) {
	if ctx == nil || ctx.Done() == nil || g.Current == nil || g.Issue == nil ||
		g.Environment != environment || !originEnvironment.MatchString(environment) ||
		g.Project != firebaseProjectID || !googleProject.MatchString(g.Project) ||
		(capability != "verify-phone" && capability != "device-wake") {
		return nil, errGoogleSession
	}
	deadline, ok := ctx.Deadline()
	if !ok {
		return nil, errGoogleSession
	}
	for _, key := range []string{
		"FIREBASE_AUTH_EMULATOR_HOST", "FIREBASE_CONFIG", "GOOGLE_APPLICATION_CREDENTIALS",
		"GOOGLE_API_USE_CLIENT_CERTIFICATE", "GOOGLE_API_USE_MTLS_ENDPOINT", "GOOGLE_CLOUD_UNIVERSE_DOMAIN",
		"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy",
	} {
		if _, present := os.LookupEnv(key); present {
			return nil, errGoogleSession
		}
	}
	live := func() bool {
		return ctx.Err() == nil && time.Now().Before(deadline)
	}
	if !live() || !g.Current(ctx, environment, g.Project, capability) || !live() {
		return nil, errGoogleSession
	}
	token, err := g.Issue(ctx, environment, g.Project, capability)
	if !live() || !g.Current(ctx, environment, g.Project, capability) || !live() || err != nil || token == nil {
		return nil, errGoogleSession
	}
	result := *token
	remaining := time.Until(result.Expiry)
	if result.TokenType != "Bearer" || result.RefreshToken != "" || !result.Valid() ||
		remaining <= 30*time.Second || remaining > time.Hour ||
		len(result.AccessToken) == 0 || len(result.AccessToken) > 8192 {
		return nil, errGoogleSession
	}
	for i := 0; i < len(result.AccessToken); i++ {
		if result.AccessToken[i] < 0x21 || result.AccessToken[i] > 0x7e {
			return nil, errGoogleSession
		}
	}
	if !live() {
		return nil, errGoogleSession
	}
	return &result, nil
}
