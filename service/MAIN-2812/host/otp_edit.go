package host

import (
	"context"
	"database/sql"

	"ultratel.local/chat/internal/control"
	"ultratel.local/chat/internal/identity"
	"ultratel.local/chat/internal/m3flow"
)

func bindEditOTP(cmd *m3flow.EntryCommands, c OTPClaim) error {
	if cmd == nil || cmd.Operation != c.Action || cmd.Key == "" || cmd.Key != c.Operation {
		return identity.Unavailable
	}
	p := identity.Platform(cmd.Platform)
	if !p.Mobile() && !p.Desktop() {
		return identity.Unavailable
	}
	switch c.Binding.Purpose {
	case identity.Phone:
		if c.Binding.Channel != identity.SMS {
			return identity.Unavailable
		}
	case identity.Email, identity.OpenPIN, identity.ErasePIN:
		if c.Binding.Channel != identity.Mail {
			return identity.Unavailable
		}
	default:
		return identity.Unavailable
	}
	switch c.Action {
	case "beginEdit":
		if ownerNil(cmd.Edit) {
			return identity.Unavailable
		}
		cmd.Edit = editOTPRows{cmd.Edit, c, cmd.Platform}
	case "sendOTP", "checkOTP":
		if ownerNil(cmd.EditOTP.Rows) {
			return identity.Unavailable
		}
		cmd.EditOTP.Rows = editOTPChallengeRows{cmd.EditOTP.Rows, c, cmd.Platform}
	default:
		return identity.Unavailable
	}
	return nil
}

type editOTPRows struct {
	control.EditRows
	claim    OTPClaim
	platform string
}

func (s editOTPRows) LockEdit(ctx context.Context, tx *sql.Tx, key string) (control.EditInput, error) {
	var zero control.EditInput
	if ownerNil(ctx) || tx == nil || key != s.claim.Operation {
		return zero, identity.Unavailable
	}
	x, err := s.EditRows.LockEdit(ctx, tx, key)
	if err != nil {
		return zero, err
	}
	if x.Begin == nil || x.Finish != nil || x.Begin.FreshUnlockPIN == nil || x.Begin.Budget != nil ||
		string(x.Request.Platform) != s.platform || x.Request.Purpose != s.claim.Binding.Purpose {
		return zero, identity.Unavailable
	}
	begin := *x.Begin
	b := identity.Binding{
		FlowID: x.Request.FlowID, Device: x.Request.Device, Purpose: x.Request.Purpose,
		Channel: identity.Mail, DestinationRef: x.Target, ChallengeID: begin.ChallengeID,
	}
	switch b.Purpose {
	case identity.Phone:
		b.Channel = identity.SMS
	case identity.Email:
	case identity.OpenPIN, identity.ErasePIN:
		b.DestinationRef = x.Registry.Owner.MailRef
	default:
		return zero, identity.Unavailable
	}
	begin.Budget, _, err = s.claim.capabilities(ctx, tx, x.At, b)
	if err != nil {
		return zero, err
	}
	x.Begin = &begin
	return x, nil
}

type editOTPChallengeRows struct {
	control.EditChallengeRows
	claim    OTPClaim
	platform string
}

func (s editOTPChallengeRows) LockEditChallenge(ctx context.Context, tx *sql.Tx, key string) (control.EditChallengeInput, error) {
	var zero control.EditChallengeInput
	if ownerNil(ctx) || tx == nil || key != s.claim.Operation {
		return zero, identity.Unavailable
	}
	x, err := s.EditChallengeRows.LockEditChallenge(ctx, tx, key)
	if err != nil {
		return zero, err
	}
	if x.Operation != key || x.Action != s.claim.Action || x.Budget != nil || x.OTP != nil ||
		string(x.Request.Platform) != s.platform || x.Request.Purpose != s.claim.Binding.Purpose {
		return zero, identity.Unavailable
	}
	b := x.Binding
	switch x.Action {
	case "sendOTP":
		if b.ChallengeID == "" || x.ChallengeID == b.ChallengeID {
			return zero, identity.Unavailable
		}
		b.ChallengeID = x.ChallengeID
	case "checkOTP":
		if x.ChallengeID != b.ChallengeID {
			return zero, identity.Unavailable
		}
	default:
		return zero, identity.Unavailable
	}
	x.Budget, x.OTP, err = s.claim.capabilities(ctx, tx, x.At, b)
	if err != nil {
		return zero, err
	}
	return x, nil
}
