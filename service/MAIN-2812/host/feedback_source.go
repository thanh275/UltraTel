package host

import (
	"context"
	"crypto/sha256"
	"strings"
	"time"
)

// SESFeedback is one immutable deployment binding. The caller owns its lifecycle
// and pins the signed environment, SES identity, dedicated topic and trusted queue.
// LeafSHA256 pins the exact leaf DER from signed deployment configuration
// independent of the queue and CertURL. Certificate rotation requires a fresh
// deployment pin and continued independent chain and current authority checks.
// Current verifies the active pinned subscription, dedicated source policy and
// queue, and the signing certificate chain, host, issuer, status and exact current
// leaf pin for CertURL. Read returns exclusively owned, bounded, immutable SNS
// payload and pinned leaf DER for an opaque event reference. Filter unrelated
// events before queueing. Never put contacts or credentials in queue IDs or logs.
// Claim durably and atomically binds all claim fields to this subscription and
// returns a verified opaque destination reference. Identical events must map
// idempotently to the same reference. Reject mismatches. Hold no locks across
// provider calls.
type SESFeedback struct {
	Environment, Account, IdentityARN string
	ConfigurationSet, Sender         string
	TopicARN, CertURL                string
	LeafSHA256                       [32]byte
	Current                          func(context.Context) bool
	Read                             func(context.Context, string) ([]byte, []byte, error)
	Claim                            func(context.Context, SESFeedbackClaim) (string, error)
}

type SESFeedbackClaim struct {
	Environment, TopicARN, EventRef, MessageID string
	Recipient, Reason                          string
	Observed                                   time.Time
}

func (s SESFeedback) bind(ctx context.Context, env string, mail SESMail) (source MailFeedbackSource, err error) {
	defer func() {
		if recover() != nil {
			source, err = MailFeedbackSource{}, errChatUnavailable
		}
	}()
	if !chatContextLive(ctx) || !originEnvironment.MatchString(env) || s.Environment != env ||
		mail.Environment != env || s.Sender != mail.Sender || !sesMailbox(s.Sender) ||
		s.ConfigurationSet != mail.ConfigurationSet || !sesConfigSet.MatchString(s.ConfigurationSet) ||
		len(s.Account) != 12 || !snsTopicARN.MatchString(s.TopicARN) ||
		!strings.HasPrefix(s.TopicARN, "arn:aws:sns:ap-southeast-1:"+s.Account+":") ||
		len(s.TopicARN)-strings.LastIndexByte(s.TopicARN, ':')-1 > 256 || !snsCertURL.MatchString(s.CertURL) ||
		s.LeafSHA256 == ([32]byte{}) || s.Current == nil || s.Read == nil || s.Claim == nil {
		return MailFeedbackSource{}, errChatUnavailable
	}
	prefix := "arn:aws:ses:ap-southeast-1:" + s.Account + ":identity/"
	if !strings.HasPrefix(s.IdentityARN, prefix) || len(s.IdentityARN) == len(prefix) ||
		!s.Current(ctx) || !chatContextLive(ctx) {
		return MailFeedbackSource{}, errChatUnavailable
	}
	return MailFeedbackSource{
		Environment:      env,
		ConfigurationSet: s.ConfigurationSet,
		Authenticate:     s.authenticate,
	}, nil
}

func (s SESFeedback) authenticate(ctx context.Context, env, set, ref string) (destination, reason string, observed time.Time, err error) {
	defer func() {
		if recover() != nil || err != nil {
			destination, reason, observed, err = "", "", time.Time{}, errChatUnavailable
		}
	}()
	if !chatContextLive(ctx) || env != s.Environment || set != s.ConfigurationSet ||
		s.LeafSHA256 == ([32]byte{}) || !otpBudgetID.MatchString(ref) {
		return "", "", time.Time{}, errChatUnavailable
	}
	deadline, ok := ctx.Deadline()
	live := func() bool {
		return chatContextLive(ctx) && time.Now().Before(deadline)
	}
	current := func() bool {
		return live() && s.Current(ctx) && live()
	}
	if !ok || !current() {
		return "", "", time.Time{}, errChatUnavailable
	}
	payload, der, err := s.Read(ctx, ref)
	if err != nil || len(payload) == 0 || len(payload) > 384<<10 ||
		len(der) == 0 || len(der) > 64<<10 {
		return "", "", time.Time{}, errChatUnavailable
	}
	payload = append([]byte(nil), payload...)
	defer clear(payload)
	der = append([]byte(nil), der...)
	defer clear(der)
	if !current() || sha256.Sum256(der) != s.LeafSHA256 {
		return "", "", time.Time{}, errChatUnavailable
	}
	message, id, published, err := verifiedSNS(payload, s.TopicARN, s.CertURL, der)
	if err != nil || !current() {
		return "", "", time.Time{}, errChatUnavailable
	}
	address, reason, observed, err := sesReport(message, s.Account, s.IdentityARN, s.Sender, set, published)
	if err != nil || !current() {
		return "", "", time.Time{}, errChatUnavailable
	}
	destination, err = s.Claim(ctx, SESFeedbackClaim{
		Environment: env, TopicARN: s.TopicARN, EventRef: ref, MessageID: id,
		Recipient: address, Reason: reason, Observed: observed,
	})
	if err != nil || !otpBudgetID.MatchString(destination) || !current() {
		return "", "", time.Time{}, errChatUnavailable
	}
	return destination, reason, observed, nil
}
