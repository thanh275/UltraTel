package m3flow

import (
	"context"
	"database/sql"
	"strings"

	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/control"
	"ultratel.local/chat/internal/devices"
	"ultratel.local/chat/internal/identity"
)

// EntryExtension holds exactly one provider from verified server admission.
// No slot accepts requests, proof envelopes or client-supplied capabilities.
type EntryExtension struct {
	RestartEnvironment string
	Mail               *identity.SQLMobileMail
	Access             *control.SQLMobileProvider
	Link               *identity.SQLLinkRows
	Edit               *control.SQLEditRows
	Restart            *EntryRestart
}

func (x *EntryExtension) single() bool {
	n := 0
	for _, present := range []bool{x.Mail != nil, x.Access != nil, x.Link != nil, x.Edit != nil, x.Restart != nil} {
		if present {
			n++
		}
	}
	return n == 1 && (x.Restart != nil) == (x.RestartEnvironment != "")
}

func (x *EntryExtension) selectGrant(cmd *EntryCommands, e EntryEvidence, fields map[string]any) *identity.EntryGrant {
	p := identity.Platform(cmd.Platform)
	phone := p == "IP" || p == "AN"
	flow, _ := fields["flow_id"].(string)
	hasFlow := privateHeaderValid(e.Flow, 8192)
	session := privateHeaderValid(e.Bearer, 8192)
	switch {
	case x.Mail != nil:
		r := x.Mail
		k := r.Key
		if !phone || !hasFlow || e.Bearer != "" || e.Operation != "sendOTP" && e.Operation != "checkOTP" || k.Action != e.Operation || k.Operation != e.Key ||
			k.Request.Platform != p || k.Request.Purpose != identity.Login || k.Request.FlowID != flow || k.Request.Device != r.Grant.Device ||
			k.Installation != r.Grant.Installation || k.Lifetime == "" || r.Fence == nil || r.Vault.Environment != r.Grant.Environment ||
			fields["purpose"] != "login" || fields["channel"] != "email" || e.Operation == "checkOTP" && fields["challenge_id"] != k.ChallengeID {
			return nil
		}
		cmd.Mobile.Source = r
		return &r.Grant
	case x.Access != nil:
		r := x.Access
		b := r.Binding
		if !phone || e.Operation != "unlock" || cmd.UnlockClass != "login" || !hasFlow || e.Bearer != "" || b.FlowID != flow || flow == "" ||
			b.Input.Info.Platform != p || b.Input.Operation != e.Key || b.Input.NewSession == "" || b.Installation != r.Grant.Installation ||
			!b.Input.Scope.Valid() || b.Input.Current != (devices.Ticket{}) || b.Owner.ID != b.Input.Scope.Account ||
			b.Owner.Generation != b.Input.Scope.Generation || b.Owner.PinEpoch != b.Input.Scope.PinEpoch ||
			b.Challenge == "" || b.Lifetime == "" || b.VerifyOperation == "" || b.VerifyOperation == e.Key ||
			r.VerifyClaim == "" || r.VerifyClaim == r.Grant.ClaimID ||
			b.Input.Scope.Device != r.Grant.Device || r.Revision < 2 || r.Revision > 9007199254740991 ||
			r.ControlRevision == 0 || r.ControlRevision >= 9007199254740991 ||
			fields["revision"] != int64(r.ControlRevision) || r.Fence == nil || r.Acquire == nil || r.Apply == nil ||
			r.Vault.Environment != r.Grant.Environment || r.Flows.Environment != r.Grant.Environment {
			return nil
		}
		cmd.Access.Provider = r
		return &r.Grant
	case x.Link != nil:
		r := x.Link
		if e.Flow != "" || r.CallerPlatform != p || r.CallerDevice != r.Grant.Device || r.Vault.Environment != r.Grant.Environment ||
			r.Request.Purpose != identity.Link || !r.Request.Platform.Desktop() || fields["binding"] != r.Binding {
			return nil
		}
		switch e.Operation {
		case "createQR":
			if r.Action != identity.LinkCreate || e.Bearer != "" || !p.Desktop() || fields["platform"] != string(p) {
				return nil
			}
		case "approveQR":
			if r.Action != identity.LinkDecide || !session || !phone || fields["decision"] != r.Decision || fields["challenge_id"] != r.Request.FlowID || r.Phone == nil {
				return nil
			}
		case "claimQR":
			if r.Action != identity.LinkClaim || e.Bearer != "" || !p.Desktop() || fields["challenge_id"] != r.Request.FlowID || r.Phone == nil {
				return nil
			}
		default:
			return nil
		}
		cmd.Link = r
		return &r.Grant
	case x.Edit != nil:
		r := x.Edit
		b := r.Expected
		if r.Actor.Scope.Device != r.Grant.Device || r.Request.Device != r.Grant.Device || r.Request.Platform != p || r.Request.FlowID != b.FlowID ||
			b.Device != r.Request.Device || r.Request.Purpose != b.Purpose || fields["purpose"] != string(b.Purpose) ||
			r.Vault.Environment != r.Grant.Environment || r.Flows.Environment != r.Grant.Environment {
			return nil
		}
		switch e.Operation {
		case "beginEdit":
			if !session || e.Flow != "" || fields["revision"] != int64(r.OwnerRevision) || r.PIN == nil || r.Version != 0 {
				return nil
			}
			_, hasTarget := fields["target_ref"]
			if hasTarget != (b.Purpose == identity.Phone || b.Purpose == identity.Email) {
				return nil
			}
			cmd.Edit = r
		case "sendOTP", "checkOTP":
			if !hasFlow || e.Bearer != "" || flow != b.FlowID || fields["channel"] != string(b.Channel) || r.Version == 0 ||
				e.Operation == "checkOTP" && (fields["challenge_id"] != b.ChallengeID || r.IssueAuthorization == nil) {
				return nil
			}
			cmd.EditOTP.Rows = r
		case "changeIdentity":
			if !session || !hasFlow || flow != b.FlowID || fields["revision"] != int64(r.OwnerRevision) || r.Version == 0 || r.ProofID == "" {
				return nil
			}
			cmd.Change.Rows = r
		default:
			return nil
		}
		return &r.Grant
	}
	return nil
}

// Restart shares the original PIN operation. Its own authenticated journal
// owns the live head and replay, never a second action in entry_claim.
func (x *EntryExtension) bindRestart(ctx context.Context, db *sql.DB, env string, e EntryEvidence, l *EntryLease) error {
	r := x.Restart
	path := map[string]string{"restart": "/v1/account/restarts", "restartAccount": "/v1/account/restarts/commit"}[e.Operation]
	origin, ok := strings.CutSuffix(e.AbsoluteURI, path)
	if r == nil || x.RestartEnvironment != env || l.Commands != nil || !l.Current() || ctx.Err() != nil || !sessionEnvironment.MatchString(env) || !ok || path == "" || !validSessionOrigin(origin) ||
		e.Method != "POST" || l.Operation != e.Operation || l.Key != e.Key || r.Key != e.Key || r.Pin.Original.Operation != e.Key ||
		!privateHeaderValid(e.Receipt, 8192) || !privateHeaderValid(e.Device, 8192) || e.Bearer != "" || e.Flow != "" ||
		r.Current == nil || r.ReceiptRef == nil || r.Dispatch != nil && r.Dispatch.DB != db {
		return c.Denied
	}
	fields, err := e.commandFields()
	if err != nil || fields["protected_authorization"] == nil || fields["generation"] != int64(r.Pin.Original.Scope.Generation) || !r.Current(ctx, r.Pin) || !l.Current() || ctx.Err() != nil {
		return c.Denied
	}
	copy := *r
	l.Restart = &copy
	return nil
}
