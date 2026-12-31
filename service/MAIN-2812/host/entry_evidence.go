package host

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"strings"
	"time"

	"ultratel.local/chat/internal/identity"
	"ultratel.local/chat/internal/m3flow"
	r "ultratel.local/chat/m5runtime"
)

func validEntryIndex(s string) bool {
	raw, err := hex.DecodeString(s)
	return err == nil && len(raw) == 32 && hex.EncodeToString(raw) == s && [32]byte(raw) != [32]byte{}
}

func entryEdit(p identity.Purpose) bool {
	return p == identity.Phone || p == identity.Email || p == identity.OpenPIN || p == identity.ErasePIN
}

func entryPhone(p identity.Platform) bool { return p == "AN" || p == "IP" }

// Match the operation grammar of parseEntry and EntryWitness. OTP budget
// identifiers are deliberately narrower than an identity commit key.
func entryOperation(key string) bool {
	if len(key) == 0 || len(key) > 256 {
		return false
	}
	for i := 0; i < len(key); i++ {
		if key[i] < 0x21 || key[i] > 0x7e || key[i] == ',' {
			return false
		}
	}
	return true
}

// SQLFlowRows writes plain Start. A separately issued first SMS can be
// witnessed during receipt recovery only, with the exact signup binding.
// ManagedFlow.Check verifies the staged durable challenge and issuing claim.
func (d EntryDecision) firstSMS() bool {
	return d.Challenge.Action == "startAuth" && (d.OTP != (identity.Binding{}) || d.IssueOperation != "")
}
func (d EntryDecision) validStart() bool {
	if d.Challenge.Action != "startAuth" {
		return true
	}
	r, b := d.Request, d.OTP
	if d.FlowVersion != 0 || !otpBudgetID.MatchString(r.PhoneRef) || !validEntryIndex(d.PhoneIndex) {
		return false
	}
	if r.Platform != d.Platform || r.Device != d.Device || (!r.Platform.Mobile() && !r.Platform.Desktop()) {
		return false
	}
	switch r.Purpose {
	case identity.Signup, identity.Replace:
		if !r.Platform.Mobile() {
			return false
		}
	case identity.Login:
		return !d.firstSMS()
	default:
		return false
	}
	if !d.firstSMS() {
		return true
	}
	return r.Platform.Mobile() && (r.Purpose == identity.Signup || r.Purpose == identity.Replace) &&
		b.Device == d.Device && r.Device == d.Device && b.FlowID == r.FlowID && b.Purpose == r.Purpose &&
		b.Channel == identity.SMS && b.DestinationRef == r.PhoneRef && otpBudgetID.MatchString(b.ChallengeID) &&
		otpBudgetID.MatchString(d.IssueOperation) && d.IssueOperation == d.Challenge.Operation
}

func (d EntryDecision) checkScope(s m3flow.EntryScope) error {
	action := d.Challenge.Action
	req, otp := d.Request, d.OTP
	if !d.controlBound() || !entryOperation(d.Challenge.Operation) || !d.validStart() || s.Revision != d.Challenge.Handles.Revision ||
		s.Platform != "" && s.Platform != string(d.Platform) || s.Purpose != "" && s.Purpose != string(req.Purpose) ||
		s.Flow != "" && s.Flow != req.FlowID || s.Channel != "" && s.Channel != string(otp.Channel) ||
		action != "unlock" && s.Revision != 0 && d.Revision != s.Revision || s.Generation != 0 && s.Generation != d.Owner.Generation ||
		s.Binding != d.QRBinding || s.Decision != d.Decision {
		return identity.Denied
	}
	if d.Owner != (identity.Owner{}) {
		if req.Purpose == identity.Signup {
			return identity.Denied
		}
		o := d.Owner
		if !otpBudgetID.MatchString(o.ID) || !otpBudgetID.MatchString(o.PhoneRef) || !otpBudgetID.MatchString(o.MailRef) ||
			o.Generation == 0 || o.Revision == 0 || o.PinEpoch == 0 || d.OwnerEpoch == 0 || !validEntryIndex(d.PhoneIndex) {
			return identity.Denied
		}
	} else if d.OwnerEpoch != 0 || action != "createQR" && !(req.Purpose == identity.Signup && validEntryIndex(d.PhoneIndex)) {
		return identity.Denied
	}
	if action != "unlock" && d.UnlockClass != "" || action != "changeIdentity" && (d.EditedOwner != (identity.Owner{}) || d.EditedPhoneIndex != "") {
		return identity.Denied
	}
	if action != "restart" && action != "restartAccount" && d.RestartMode != 0 {
		return identity.Denied
	}
	if action == "restart" || action == "restartAccount" {
		if d.Owner.ID == "" || d.RestartMode == 0 || d.OTP != (identity.Binding{}) || d.IssueOperation != "" || d.TargetRef != "" || s.Generation != d.Owner.Generation ||
			d.Challenge.Handles.RestartProofTag == [32]byte{} || d.Challenge.Handles.Receipt == [32]byte{} ||
			d.Request != (identity.Request{}) || d.Session != (SignedSession{}) || d.FlowVersion != 0 ||
			d.RestartPin.Original.Operation != d.Challenge.Operation || d.RestartPin.Original.Scope != ownerScope(d.Owner, d.Device) ||
			d.RestartPin.Installation != d.Installation || d.RestartPin.Issued == "" || d.RestartPin.Authority == "" || d.RestartPin.Binding == "" {
			return identity.Denied
		}
		return nil
	}
	needFlow := action != "refreshLocked" && !(action == "unlock" && d.UnlockClass == "session")
	if needFlow {
		if !otpBudgetID.MatchString(req.FlowID) || !otpBudgetID.MatchString(req.Device) || d.FlowVersion > 9007199254740991 ||
			req.Until.IsZero() || req.Until != req.Until.UTC().Truncate(time.Microsecond) ||
			action != "approveQR" && (req.Device != d.Device || req.Platform != d.Platform) {
			return identity.Denied
		}
	} else if req != (identity.Request{}) || d.FlowVersion != 0 {
		return identity.Denied
	}
	if action == "sendOTP" || action == "checkOTP" || action == "beginEdit" || action == "changeIdentity" {
		if otp.Device != d.Device || otp.FlowID != req.FlowID || otp.Purpose != req.Purpose ||
			!otpBudgetID.MatchString(otp.DestinationRef) || !otpBudgetID.MatchString(otp.ChallengeID) ||
			action != "changeIdentity" && !identity.ValidOTPOperation(action, d.Challenge.Operation) {
			return identity.Denied
		}
		if action == "checkOTP" {
			if !otpBudgetID.MatchString(d.IssueOperation) || d.IssueOperation == d.Challenge.Operation || s.Challenge != otp.ChallengeID {
				return identity.Denied
			}
		} else if action != "changeIdentity" && d.IssueOperation != d.Challenge.Operation {
			return identity.Denied
		}
		switch req.Purpose {
		case identity.Login:
			if otp.Channel != identity.Mail || otp.DestinationRef != d.Owner.MailRef {
				return identity.Denied
			}
		case identity.Phone, identity.Email:
			channel, current := identity.Mail, d.Owner.MailRef
			if req.Purpose == identity.Phone {
				if !req.Platform.Mobile() && !req.Platform.Desktop() {
					return identity.Denied
				}
				channel, current = identity.SMS, d.Owner.PhoneRef
			}
			if !otpBudgetID.MatchString(d.TargetRef) || current == d.TargetRef || otp.Channel != channel || otp.DestinationRef != d.TargetRef {
				return identity.Denied
			}
		case identity.OpenPIN, identity.ErasePIN:
			if d.TargetRef != "" || otp.Channel != identity.Mail || otp.DestinationRef != d.Owner.MailRef {
				return identity.Denied
			}
		case identity.Signup, identity.Replace:
			if !req.Platform.Mobile() || otp.Channel != identity.SMS && otp.Channel != identity.Mail ||
				otp.Channel == identity.SMS && otp.DestinationRef != req.PhoneRef {
				return identity.Denied
			}
		default:
			return identity.Denied
		}
	}
	switch action {
	case "startAuth", "cancelAuth":
		if action == "cancelAuth" && d.FlowVersion == 0 {
			return identity.Denied
		}
	case "register":
		if d.NewSessionDigest == [32]byte{} || d.InfoDigest == [32]byte{} || !otpBudgetID.MatchString(d.RegisterID) || d.RegisterID == d.Owner.ID || !d.Platform.Mobile() || req.Purpose != identity.Signup && req.Purpose != identity.Replace || d.FlowVersion == 0 {
			return identity.Denied
		}
	case "sendOTP", "checkOTP":
		if d.FlowVersion == 0 {
			return identity.Denied
		}
		if req.Purpose == identity.Login && entryPhone(req.Platform) && action == "checkOTP" &&
			(d.PINUntilMicros <= d.FromMicros || d.PINUntilMicros > req.Until.UnixMicro()) {
			return identity.Denied
		}
	case "beginEdit", "changeIdentity":
		if !entryEdit(req.Purpose) || d.Owner.Revision != s.Revision || s.Revision >= 9007199254740991 {
			return identity.Denied
		}
		if action == "beginEdit" && (d.FlowVersion != 0 || !otpBudgetID.MatchString(d.ProofRef) ||
			s.Target != (req.Purpose == identity.Phone || req.Purpose == identity.Email)) {
			return identity.Denied
		}
		if action == "changeIdentity" {
			if d.FlowVersion == 0 || !otpBudgetID.MatchString(d.EditRef) || d.EditRef == d.Challenge.Operation || d.EditRef == d.ClaimID || d.EditRef == otp.ChallengeID || d.IssueOperation != "" && (!otpBudgetID.MatchString(d.IssueOperation) || d.IssueOperation == d.Challenge.Operation) {
				return identity.Denied
			}
			after := d.Owner
			after.Revision++
			switch req.Purpose {
			case identity.Email:
				after.MailRef = d.TargetRef
			case identity.Phone:
				after.PhoneRef = d.TargetRef
				if !validEntryIndex(d.EditedPhoneIndex) || d.EditedPhoneIndex == d.PhoneIndex {
					return identity.Denied
				}
			default:
				after.PinEpoch++
			}
			if after != d.EditedOwner || req.Purpose != identity.Phone && d.EditedPhoneIndex != "" {
				return identity.Denied
			}
		}
	case "createQR", "approveQR", "claimQR":
		if req.Purpose != identity.Link || !req.Platform.Desktop() || req.PhoneRef != "" || d.TargetSessionDigest == [32]byte{} ||
			d.QRBinding == "" || action != "createQR" && req.FlowID != s.Challenge || action == "approveQR" && !entryPhone(d.Platform) ||
			action == "createQR" && d.Owner != (identity.Owner{}) || d.FlowVersion != 0 {
			return identity.Denied
		}
	case "unlock":
		if s.Revision != d.ControlRevision || !otpBudgetID.MatchString(d.ProofRef) || d.InfoDigest == [32]byte{} {
			return identity.Denied
		}
		switch d.UnlockClass {
		case "session":
			if s.Flow != "" || d.Session.Revision != d.Revision || d.NewSessionDigest != [32]byte{} {
				return identity.Denied
			}
		case "qr", "login":
			if s.Flow == "" || d.Revision != d.FlowVersion || d.NewSessionDigest == [32]byte{} ||
				d.UnlockClass == "qr" && req.Purpose != identity.Link || d.UnlockClass == "login" && req.Purpose != identity.Login {
				return identity.Denied
			}
			if entryPhone(req.Platform) && (d.UnlockClass != "login" || d.FlowVersion < 2 || d.VerifyClaim == d.ClaimID ||
				d.VerifyOperation == d.Challenge.Operation || !otpBudgetID.MatchString(d.VerifyClaim) || !identity.ValidOTPOperation("checkOTP", d.VerifyOperation) ||
				!otpBudgetID.MatchString(d.OTP.ChallengeID) || d.OTP.FlowID != req.FlowID || d.OTP.Device != req.Device ||
				d.OTP.Channel != identity.Mail || d.OTP.Purpose != identity.Login || d.OTP.DestinationRef != d.Owner.MailRef) {
				return identity.Denied
			}
		default:
			return identity.Denied
		}
	case "refreshLocked":
		if d.Revision == 0 || d.Revision != d.Session.Revision {
			return identity.Denied
		}
	default:
		return identity.Denied
	}
	return nil
}

// Only a trusted mapping service may translate public target aliases. It
// must hold its mapping locks and recheck them through the admission fence.
type EntryAlias func(context.Context, *sql.Tx, EntryDecision, string, string) (string, error)

func (d EntryDecision) checkReferences(ctx context.Context, tx *sql.Tx, e m3flow.EntryEvidence,
	cert InstallationCertificate, phone r.PhoneDirectory, alias EntryAlias) error {
	return m3flow.CheckEntryReferences(e, func(name, value string) error {
		switch name {
		case "device_public_id":
			if sha256.Sum256([]byte(value)) != cert.PublicIDHash {
				return identity.Denied
			}
		case "phone":
			if strings.TrimSpace(value) != value || ownerNil(phone) {
				return identity.Denied
			}
			index, err := phone.KeyedIndex(ctx, cert.Environment, value)
			if err != nil || !validEntryIndex(index) || index != d.PhoneIndex {
				return identity.Denied
			}
		case "destination_ref", "target_ref":
			if alias == nil {
				return identity.Denied
			}
			ref, err := alias(ctx, tx, d, name, value)
			if err != nil || !otpBudgetID.MatchString(ref) || name == "destination_ref" && ref != d.OTP.DestinationRef ||
				name == "target_ref" && ref != d.TargetRef {
				return identity.Denied
			}
		default:
			return identity.Denied
		}
		return nil
	})
}

// Both the live writer and the private broker accept only the registration
// transcript. The optional invitation is part of the signed handles too.
func registrationDecision(d EntryDecision) bool {
	q, h := d.Challenge, d.Challenge.Handles
	return q.Action == "register" && q.Environment == "staging" && q.HeaderHash != [32]byte{} &&
		h.FlowProof != [32]byte{} && h.FlowID != [32]byte{} && h.Credentials != [32]byte{} &&
		h.Username != [32]byte{} && h.DisplayName != [32]byte{} &&
		h == (m3flow.EntryHandles{FlowProof: h.FlowProof, FlowID: h.FlowID, Credentials: h.Credentials,
			Username: h.Username, DisplayName: h.DisplayName, Invite: h.Invite}) &&
		d.Session == (SignedSession{}) && d.checkScope(m3flow.EntryScope{Flow: d.Request.FlowID}) == nil
}
