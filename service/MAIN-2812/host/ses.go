package host

import (
	"context"
	"regexp"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sesv2"
	"github.com/aws/aws-sdk-go-v2/service/sesv2/types"
	"ultratel.local/chat/internal/identity"
)

type SESMail struct {
	Environment, Sender, ConfigurationSet string
	Fetch                                 func(context.Context) (aws.Credentials, error)
	Current                               func(context.Context) bool
	Allowed                               func(context.Context, identity.Binding, string) bool
}

var (
	sesLocalPart = regexp.MustCompile(`^[A-Za-z0-9_%+~-]+(\.[A-Za-z0-9_%+~-]+)*$`)
	sesDomain    = regexp.MustCompile(`^([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$`)
	sesConfigSet = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	sesCode      = regexp.MustCompile(`^[0-9]{6}$`)
)

func sesMailbox(address string) bool {
	local, domain, ok := strings.Cut(address, "@")
	return ok && len(address) <= 254 && len(local) <= 64 && len(domain) <= 253 &&
		sesLocalPart.MatchString(local) && sesDomain.MatchString(domain)
}

func (s SESMail) send(ctx context.Context, env string, b identity.Binding, address, code string, expires time.Time) (string, error) {
	if ctx == nil || s.Environment != env || !originEnvironment.MatchString(env) ||
		s.Fetch == nil || s.Current == nil || s.Allowed == nil ||
		b.Channel != identity.Mail || strings.TrimSpace(b.FlowID) == "" ||
		strings.TrimSpace(b.Device) == "" || strings.TrimSpace(b.DestinationRef) == "" ||
		strings.TrimSpace(b.ChallengeID) == "" || !sesMailbox(s.Sender) ||
		!sesMailbox(address) || strings.EqualFold(s.Sender, address) ||
		!sesConfigSet.MatchString(s.ConfigurationSet) || !sesCode.MatchString(code) {
		return "", identity.Unavailable
	}

	var vi, en string
	switch b.Purpose {
	case identity.Login:
		vi, en = "đăng nhập", "sign in"
	case identity.Signup:
		vi, en = "đăng ký", "sign up"
	case identity.Replace:
		vi, en = "thay đổi chủ tài khoản", "change account owner"
	case identity.Email:
		vi, en = "thay đổi email", "change email address"
	case identity.OpenPIN:
		vi, en = "thay đổi mã PIN mở khóa", "change unlock PIN"
	case identity.ErasePIN:
		vi, en = "thay đổi mã PIN xóa dữ liệu", "change erase PIN"
	default:
		return "", identity.Unavailable
	}

	deadline := time.Now().Add(8 * time.Second)
	if expires.Before(deadline) {
		deadline = expires
	}
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	current := func(c context.Context) bool {
		limit, ok := c.Deadline()
		live := func() bool { return ok && c.Err() == nil && time.Now().Before(limit) && time.Now().Before(deadline) }
		return live() && s.Current(c) && live() && s.Allowed(c, b, address) && live()
	}
	provider, err := temporarySession(s.Fetch, current, time.Hour)
	if err != nil {
		return "", identity.Unavailable
	}
	client, err := providerClient("email.ap-southeast-1.amazonaws.com", 8*time.Second)
	if err != nil {
		return "", identity.Unavailable
	}
	svc := sesv2.New(sesv2.Options{
		Region:       "ap-southeast-1",
		Credentials:  provider,
		HTTPClient:   client,
		Retryer:      aws.NopRetryer{},
		BaseEndpoint: aws.String("https://email.ap-southeast-1.amazonaws.com"),
	})
	until := expires.UTC().Format("2006-01-02 15:04:05 UTC")
	body := "Mã OTP để " + vi + ": " + code + "\nHết hạn lúc " + until + ". Không chia sẻ mã này.\n\n" +
		"Your OTP to " + en + ": " + code + "\nExpires at " + until + ". Do not share this code."
	input := &sesv2.SendEmailInput{
		FromEmailAddress:     aws.String(s.Sender),
		Destination:          &types.Destination{ToAddresses: []string{address}},
		ConfigurationSetName: aws.String(s.ConfigurationSet),
		Content: &types.EmailContent{Simple: &types.Message{
			Subject: &types.Content{Charset: aws.String("UTF-8"), Data: aws.String("Mã xác minh / Verification code")},
			Body:    &types.Body{Text: &types.Content{Charset: aws.String("UTF-8"), Data: aws.String(body)}},
		}},
	}
	if !current(ctx) {
		return "", identity.Unavailable
	}
	out, err := svc.SendEmail(ctx, input)
	if !current(ctx) || err != nil || out == nil || out.MessageId == nil {
		return "", identity.Unavailable
	}
	id := *out.MessageId
	if len(id) == 0 || len(id) > 512 {
		return "", identity.Unavailable
	}
	for i := 0; i < len(id); i++ {
		if id[i] < '!' || id[i] > '~' {
			return "", identity.Unavailable
		}
	}
	return id, nil
}
