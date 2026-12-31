package host

import (
	"context"
	"database/sql"
	"time"

	identity "ultratel.local/chat/internal/identity"
)

// OTPClaim is supplied by the protected admitted command, never the request body.
type OTPClaim struct {
	Environment, Operation, Action string
	Binding                        identity.Binding
	Current                        func(context.Context, string, identity.Binding) bool
	PerDevice, PerDestination      int
}

// capabilities binds disposable capabilities to the caller's claim transaction.
func (c OTPClaim) capabilities(ctx context.Context, tx *sql.Tx, at time.Time, b identity.Binding) (identity.Budget, identity.OTPAuthority, error) {
	if ctx == nil || ctx.Err() != nil || tx == nil || at.IsZero() || c.Current == nil ||
		!originEnvironment.MatchString(c.Environment) || c.Binding != b || !identity.ValidOTPOperation(c.Action, c.Operation) {
		return nil, nil, identity.Unavailable
	}
	for _, id := range []string{b.ChallengeID, b.FlowID, b.Device, b.DestinationRef} {
		if !otpBudgetID.MatchString(id) {
			return nil, nil, identity.Unavailable
		}
	}
	switch b.Channel {
	case identity.SMS:
		if b.Purpose != identity.Signup && b.Purpose != identity.Replace && b.Purpose != identity.Phone {
			return nil, nil, identity.Unavailable
		}
	case identity.Mail:
		switch b.Purpose {
		case identity.Signup, identity.Replace, identity.Login, identity.Email, identity.OpenPIN, identity.ErasePIN:
		default:
			return nil, nil, identity.Unavailable
		}
	default:
		return nil, nil, identity.Unavailable
	}
	switch c.Action {
	case "beginEdit":
		switch b.Purpose {
		case identity.Phone, identity.Email, identity.OpenPIN, identity.ErasePIN:
		default:
			return nil, nil, identity.Unavailable
		}
		fallthrough
	case "sendOTP":
		if c.PerDevice <= 0 || c.PerDestination <= 0 {
			return nil, nil, identity.Unavailable
		}
	case "checkOTP":
	default:
		return nil, nil, identity.Unavailable
	}
	current := func(callCtx context.Context, scope identity.Binding) bool {
		return callCtx != nil && scope == b && ctx.Err() == nil && callCtx.Err() == nil &&
			c.Current(callCtx, c.Operation, scope) && ctx.Err() == nil && callCtx.Err() == nil
	}
	if !current(ctx, b) {
		return nil, nil, identity.Unavailable
	}
	if c.Action == "checkOTP" {
		return nil, &OTPProof{
			Context: ctx, Tx: tx, Environment: c.Environment, Operation: c.Operation,
			Expected: b, Current: current,
		}, nil
	}
	return &OTPBudget{
		Context: ctx, Tx: tx, Environment: c.Environment, Operation: c.Operation,
		Expected: b, Current: current, At: at,
		PerDevice: c.PerDevice, PerDestination: c.PerDestination,
	}, nil, nil
}
