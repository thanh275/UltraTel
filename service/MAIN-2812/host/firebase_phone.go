package host

import (
	"context"
	"os"
	"regexp"
	"strings"
	"time"

	firebase "firebase.google.com/go/v4"
	"firebase.google.com/go/v4/auth"
	"golang.org/x/oauth2"
	"google.golang.org/api/option"
	"ultratel.local/chat/internal/identity"
)

var (
	phoneServiceAccount = regexp.MustCompile(`^[a-z][a-z0-9-]{4,28}[a-z0-9]$`)
	phoneE164           = regexp.MustCompile(`^\+[1-9][0-9]{1,14}$`)
)

// verifyPhone returns an authentication event for internal deduplication before
// Flow.Check. It grants neither login nor approval. The broker must use a
// dedicated workload identity without owner privileges.
func verifyPhone(ctx context.Context, broker GoogleSession, env, account string, binding identity.Binding, phone, proof string, issued, expires time.Time) (uid string, authTime int64, err error) {
	if ctx == nil || ctx.Err() != nil {
		return "", 0, identity.Unavailable
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	name, ok := strings.CutSuffix(account, "@"+broker.Project+".iam.gserviceaccount.com")
	if !ok || !phoneServiceAccount.MatchString(name) ||
		broker.Project != firebaseProjectID || !googleProject.MatchString(broker.Project) {
		return "", 0, identity.Unavailable
	}
	now := time.Now()
	if binding.FlowID == "" || binding.Device == "" || binding.DestinationRef == "" || binding.ChallengeID == "" ||
		binding.Channel != identity.SMS ||
		(binding.Purpose != identity.Signup && binding.Purpose != identity.Replace && binding.Purpose != identity.Phone) ||
		issued.IsZero() || !issued.Before(now) || !now.Before(expires) || expires.After(issued.Add(10*time.Minute)) ||
		!phoneE164.MatchString(phone) {
		return "", 0, identity.Unavailable
	}
	if proof == "" || len(proof) > 8192 {
		return "", 0, identity.Denied
	}

	const capability = "verify-phone"
	tok, err := broker.token(ctx, env, capability)
	if err != nil {
		return "", 0, identity.Unavailable
	}
	deadline, _ := ctx.Deadline()
	live := func() bool {
		_, emulator := os.LookupEnv("FIREBASE_AUTH_EMULATOR_HOST")
		return !emulator && ctx.Err() == nil && time.Now().Before(deadline)
	}
	current := func() bool {
		return live() && broker.Current(ctx, env, broker.Project, capability) && live()
	}
	if !current() {
		return "", 0, identity.Unavailable
	}
	app, err := firebase.NewApp(ctx, &firebase.Config{ProjectID: broker.Project, ServiceAccountID: account}, option.WithTokenSource(oauth2.StaticTokenSource(tok)))
	if err != nil || app == nil || !current() {
		return "", 0, identity.Unavailable
	}
	client, err := app.Auth(ctx)
	if err != nil || client == nil || !current() || !time.Now().Before(expires) {
		return "", 0, identity.Unavailable
	}
	token, err := client.VerifyIDTokenAndCheckRevoked(ctx, proof)
	if !current() {
		return "", 0, identity.Unavailable
	}
	now = time.Now()
	if !now.Before(expires) {
		return "", 0, identity.Unavailable
	}
	if err != nil {
		if auth.IsIDTokenInvalid(err) || auth.IsUserNotFound(err) {
			return "", 0, identity.Denied
		}
		return "", 0, identity.Unavailable
	}
	if token == nil {
		return "", 0, identity.Unavailable
	}
	claimedPhone, ok := token.Claims["phone_number"].(string)
	if token.UID == "" || token.Subject != token.UID ||
		token.Issuer != "https://securetoken.google.com/"+broker.Project || token.Audience != broker.Project ||
		token.Firebase.SignInProvider != "phone" || token.Firebase.Tenant != "" || !ok || claimedPhone != phone ||
		token.AuthTime <= issued.Unix() || token.AuthTime > token.IssuedAt ||
		token.IssuedAt > now.Unix() || now.Unix() >= token.Expires {
		return "", 0, identity.Denied
	}
	return token.UID, token.AuthTime, nil
}
