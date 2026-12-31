package host

import (
	"context"
	"database/sql"
	"time"

	r "ultratel.local/chat/m5runtime"
)

// MailFeedbackSource is trusted internal infrastructure. Authenticate takes
// the environment, configuration set and opaque event reference. It must
// independently authenticate the SES event in the same AWS account and
// ap-southeast-1 region, verify the configuration set, sender, observation
// time, exact recipient and subscription, and return only the destination
// reference, permanent bounce ("bounce") or complaint ("complaint"), and time.
// The source must ignore unrelated events before queueing and handle duplicate
// deliveries through a durable claim for the committed internal event.
type MailFeedbackSource struct {
	Environment      string
	ConfigurationSet string
	Authenticate     func(context.Context, string, string, string) (string, string, time.Time, error)
}

func bindMailFeedback(life context.Context, chat *sql.DB, env string, d *r.ChatDeliveries, send OTPDispatcher, source MailFeedbackSource, live func() bool) error {
	mail := send.Mail
	if !chatContextLive(life) || live == nil || !live() || chat == nil || d == nil ||
		d.MailFeedback != nil || d.Join.DB != chat || d.Environment != env ||
		!originEnvironment.MatchString(env) || send.DB != chat || send.Environment != env ||
		mail.Environment != env || source.Environment != env || source.Authenticate == nil ||
		!sesConfigSet.MatchString(mail.ConfigurationSet) || source.ConfigurationSet != mail.ConfigurationSet {
		return errChatUnavailable
	}
	d.MailFeedback = func(ctx context.Context, id string) error {
		if !chatContextLive(ctx) || !chatContextLive(life) || !live() {
			return errChatUnavailable
		}
		ctx, cancel := context.WithCancel(ctx)
		defer cancel()
		stop := context.AfterFunc(life, cancel)
		defer stop()
		valid := func(call context.Context) bool {
			return chatContextLive(call) && chatContextLive(life) && live()
		}
		authenticate := func(call context.Context, environment, ref string) (string, string, time.Time, error) {
			if !valid(call) || environment != env || ref != id {
				return "", "", time.Time{}, errChatUnavailable
			}
			destination, reason, observed, err := source.Authenticate(call, env, mail.ConfigurationSet, id)
			if !valid(call) || err != nil {
				return "", "", time.Time{}, errChatUnavailable
			}
			return destination, reason, observed, nil
		}
		if !valid(ctx) {
			return errChatUnavailable
		}
		err := SuppressMail(ctx, chat, env, id, authenticate)
		if !valid(ctx) || err != nil {
			return errChatUnavailable
		}
		return nil
	}
	return nil
}
