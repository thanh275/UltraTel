package host

import (
	"context"
	"database/sql"

	"ultratel.local/chat/internal/identity"
	"ultratel.local/chat/internal/m3flow"
)

func bindMobileOTP(cmd *m3flow.EntryCommands, c OTPClaim) error {
	if cmd == nil || ownerNil(cmd.Mobile.Source) || cmd.Operation != c.Action || cmd.Key != c.Operation ||
		(c.Action != "sendOTP" && c.Action != "checkOTP") ||
		(cmd.Platform != "IP" && cmd.Platform != "AN") ||
		c.Binding.Purpose != identity.Login || c.Binding.Channel != identity.Mail {
		return identity.Unavailable
	}
	cmd.Mobile.Source = mobileOTPSource{MobileMailSource: cmd.Mobile.Source, claim: c, platform: cmd.Platform}
	return nil
}

type mobileOTPSource struct {
	identity.MobileMailSource
	claim    OTPClaim
	platform string
}

func (s mobileOTPSource) Lock(ctx context.Context, tx *sql.Tx, k identity.MobileMailKey) (identity.MobileMailRows, error) {
	if ownerNil(ctx) || tx == nil || k.Action != s.claim.Action || k.Operation != s.claim.Operation ||
		string(k.Request.Platform) != s.platform || k.Request.Purpose != identity.Login {
		return nil, identity.Unavailable
	}
	b := identity.Binding{
		FlowID: k.Request.FlowID, Device: k.Request.Device, DestinationRef: k.Owner.MailRef,
		ChallengeID: k.ChallengeID, Purpose: k.Request.Purpose, Channel: identity.Mail,
	}
	if b != s.claim.Binding {
		return nil, identity.Unavailable
	}
	rows, err := s.MobileMailSource.Lock(ctx, tx, k)
	if err != nil {
		return nil, err
	}
	if ownerNil(rows) {
		return nil, identity.Unavailable
	}
	return mobileOTPRows{MobileMailRows: rows, claim: s.claim, tx: tx, key: k, binding: b}, nil
}

type mobileOTPRows struct {
	identity.MobileMailRows
	claim   OTPClaim
	tx      *sql.Tx
	key     identity.MobileMailKey
	binding identity.Binding
}

func (r mobileOTPRows) Load(ctx context.Context, k identity.MobileMailKey) (identity.MobileMailLoad, error) {
	if ownerNil(ctx) || k != r.key {
		return identity.MobileMailLoad{}, identity.Unavailable
	}
	loaded, err := r.MobileMailRows.Load(ctx, k)
	if err != nil {
		return identity.MobileMailLoad{}, err
	}
	if loaded.Budget != nil || loaded.Proof != nil {
		return identity.MobileMailLoad{}, identity.Unavailable
	}
	loaded.Budget, loaded.Proof, err = r.claim.capabilities(ctx, r.tx, loaded.State.At, r.binding)
	if err != nil {
		return identity.MobileMailLoad{}, err
	}
	return loaded, nil
}
