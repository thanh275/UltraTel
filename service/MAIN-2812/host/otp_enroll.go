package host

import (
	"context"
	"database/sql"

	"ultratel.local/chat/internal/identity"
	"ultratel.local/chat/internal/m3flow"
)

func bindEnrollOTP(cmd *m3flow.EntryCommands, c OTPClaim) error {
	if cmd == nil || cmd.Operation != c.Action || cmd.Key == "" || cmd.Key != c.Operation ||
		(c.Action != "sendOTP" && c.Action != "checkOTP") {
		return identity.Unavailable
	}
	switch c.Binding.Purpose {
	case identity.Signup, identity.Replace:
		if !identity.Platform(cmd.Platform).Mobile() || ownerNil(cmd.EnrollmentOTP) ||
			(c.Binding.Channel != identity.SMS && c.Binding.Channel != identity.Mail) {
			return identity.Unavailable
		}
		cmd.EnrollmentOTP = enrollOTPRows{cmd.EnrollmentOTP, c, cmd.Platform}
	case identity.Login:
		if c.Binding.Channel != identity.Mail || ownerNil(cmd.Workspace.Rows) {
			return identity.Unavailable
		}
		switch cmd.Platform {
		case "PA", "TA", "MC", "WN", "WB":
		default:
			return identity.Unavailable
		}
		cmd.Workspace.Rows = workspaceOTPRows{cmd.Workspace.Rows, c, cmd.Platform}
	default:
		return identity.Unavailable
	}
	return nil
}

type enrollOTPRows struct {
	identity.EnrollmentOTPRows
	claim    OTPClaim
	platform string
}

func (s enrollOTPRows) LockEnrollmentOTP(ctx context.Context, tx *sql.Tx, operation string) (identity.LockedEnrollmentOTP, error) {
	if ownerNil(ctx) || tx == nil || ctx.Err() != nil || operation != s.claim.Operation || ownerNil(s.EnrollmentOTPRows) {
		return identity.LockedEnrollmentOTP{}, identity.Unavailable
	}
	locked, err := s.EnrollmentOTPRows.LockEnrollmentOTP(ctx, tx, operation)
	if err != nil {
		return locked, err
	}
	r := locked.Request
	if string(r.Platform) != s.platform || locked.Budget != nil || locked.Proof != nil {
		return identity.LockedEnrollmentOTP{}, identity.Unavailable
	}
	var destination string
	switch locked.Channel {
	case identity.SMS:
		destination = r.PhoneRef
	case identity.Mail:
		destination = locked.MailRef
	default:
		return identity.LockedEnrollmentOTP{}, identity.Unavailable
	}
	b := identity.Binding{
		FlowID: r.FlowID, Device: r.Device, DestinationRef: destination,
		ChallengeID: locked.ChallengeID, Purpose: r.Purpose, Channel: locked.Channel,
	}
	locked.Budget, locked.Proof, err = s.claim.capabilities(ctx, tx, locked.At, b)
	if err != nil {
		return identity.LockedEnrollmentOTP{}, err
	}
	return locked, nil
}

type workspaceOTPRows struct {
	identity.WorkspaceMailRows
	claim    OTPClaim
	platform string
}

func (s workspaceOTPRows) LockWorkspaceMail(ctx context.Context, tx *sql.Tx, operation string) (identity.LockedWorkspaceMail, error) {
	if ownerNil(ctx) || tx == nil || ctx.Err() != nil || operation != s.claim.Operation || ownerNil(s.WorkspaceMailRows) {
		return identity.LockedWorkspaceMail{}, identity.Unavailable
	}
	locked, err := s.WorkspaceMailRows.LockWorkspaceMail(ctx, tx, operation)
	if err != nil {
		return locked, err
	}
	r := locked.Request
	if string(r.Platform) != s.platform || locked.Operation != operation || locked.Action != s.claim.Action ||
		locked.Budget != nil || locked.Proof != nil {
		return identity.LockedWorkspaceMail{}, identity.Unavailable
	}
	b := identity.Binding{
		FlowID: r.FlowID, Device: r.Device, DestinationRef: locked.Owner.MailRef,
		ChallengeID: locked.ChallengeID, Purpose: r.Purpose, Channel: identity.Mail,
	}
	locked.Budget, locked.Proof, err = s.claim.capabilities(ctx, tx, locked.At, b)
	if err != nil {
		return identity.LockedWorkspaceMail{}, err
	}
	return locked, nil
}
