package host

import (
	"context"
	"database/sql"
	"time"

	"ultratel.local/chat/internal/identity"
)

type OTPDispatcher struct {
	DB          *sql.DB
	Environment string
	Mail        SESMail
	Current     func(context.Context, identity.Binding) bool
	MailKey     func(context.Context) ([]byte, error)
	Address     func(context.Context, identity.Binding) (string, error)
}

const dispatchBinding = `environment=$1 AND challenge_id=$2 AND flow_id=$3
 AND device=$4 AND destination_ref=$5 AND purpose=$6 AND channel=$7 AND issue_op=$8`

const dispatchLive = ` AND expires_at > clock_timestamp()
 AND (channel <> 'email' OR NOT EXISTS (
 SELECT 1 FROM otp.suppressed WHERE environment=$1 AND destination_ref=$5))`

func (s OTPDispatcher) Dispatch(ctx context.Context, operation string, b identity.Binding) error {
	if ctx == nil || s.DB == nil || s.Current == nil || !originEnvironment.MatchString(s.Environment) ||
		operation == "" || b.ChallengeID == "" || b.FlowID == "" || b.Device == "" || b.DestinationRef == "" {
		return identity.Unavailable
	}
	switch b.Channel {
	case identity.SMS:
		if b.Purpose != identity.Signup && b.Purpose != identity.Replace && b.Purpose != identity.Phone {
			return identity.Denied
		}
	case identity.Mail:
		if s.MailKey == nil || s.Address == nil || s.Mail.Environment != s.Environment {
			return identity.Unavailable
		}
		switch b.Purpose {
		case identity.Signup, identity.Replace, identity.Login, identity.Email, identity.OpenPIN, identity.ErasePIN:
		default:
			return identity.Denied
		}
	default:
		return identity.Denied
	}

	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	current := func() bool {
		return ctx.Err() == nil && s.Current(ctx, b) && ctx.Err() == nil
	}
	if !current() {
		return identity.Denied
	}
	args := []any{s.Environment, b.ChallengeID, b.FlowID, b.Device, b.DestinationRef, string(b.Purpose), string(b.Channel), operation}
	var expires time.Time
	err := s.DB.QueryRowContext(ctx, `UPDATE otp.challenge SET state='sending'
 WHERE `+dispatchBinding+` AND state='queued'`+dispatchLive+` RETURNING expires_at`, args...).Scan(&expires)
	if err != nil {
		return identity.Unavailable
	}
	ready := false
	defer func() {
		if !ready {
			cleanup, stop := context.WithTimeout(context.Background(), 2*time.Second)
			defer stop()
			_, _ = s.DB.ExecContext(cleanup, `UPDATE otp.challenge SET state='unknown', tag=NULL
 WHERE `+dispatchBinding+` AND state='sending'`, args...)
		}
	}()

	ctx, stop := context.WithDeadline(ctx, expires)
	defer stop()
	var tag []byte
	if b.Channel == identity.Mail {
		if !current() {
			return identity.Denied
		}
		code, err := mintMailCode()
		if err != nil || !current() {
			return identity.Unavailable
		}
		key, err := s.MailKey(ctx)
		if err == nil {
			tag, err = mailTag(key, s.Environment, b, code)
		}
		for i := range key {
			key[i] = 0
		}
		if err != nil || !current() {
			return identity.Unavailable
		}
		address, err := s.Address(ctx, b)
		if err != nil || !current() {
			return identity.Unavailable
		}
		var live bool
		err = s.DB.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM otp.challenge
 WHERE `+dispatchBinding+` AND state='sending'`+dispatchLive+`)`, args...).Scan(&live)
		if err != nil || !live || !current() {
			return identity.Unavailable
		}
		if _, err = s.Mail.send(ctx, s.Environment, b, address, code, expires); err != nil {
			return identity.Unavailable
		}
	}

	if !current() {
		return identity.Denied
	}
	result, err := s.DB.ExecContext(ctx, `UPDATE otp.challenge SET state='ready', tag=$9
 WHERE `+dispatchBinding+` AND state='sending'`+dispatchLive, append(args, tag)...)
	if err != nil {
		return identity.Unavailable
	}
	n, err := result.RowsAffected()
	if err != nil || n != 1 || ctx.Err() != nil {
		return identity.Unavailable
	}
	ready = true
	return nil
}
