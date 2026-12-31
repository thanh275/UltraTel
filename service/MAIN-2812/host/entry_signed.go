package host

import (
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"time"

	"ultratel.local/chat/internal/identity"
	"ultratel.local/chat/internal/m3flow"
	"ultratel.local/chat/internal/restart"
)

// EntryPins are independently provisioned, never carried in an operation.
// Distinct authorities attest installations, issue execution grants and
// authorize receipt-only turns. The keyed request tag covers the exact
// UTDEVICE1 transcript including all original credentials and request bytes.
type EntryPins struct {
	Installation     InstallationTrust
	Execute, Receipt [ed25519.PublicKeySize]byte
	MaxProof         time.Duration
	BindingKey       func(context.Context) ([32]byte, error)
}

func (p EntryPins) valid() bool {
	i := p.Installation
	return p.MaxProof >= time.Microsecond && p.MaxProof <= 30*time.Second && p.MaxProof%time.Microsecond == 0 &&
		i.Current != nil && i.Current() && i.MaxLifetime > 0 && p.BindingKey != nil &&
		validReleaseKey(i.Pin) && validReleaseKey(p.Execute) && validReleaseKey(p.Receipt) &&
		i.Pin != p.Execute && i.Pin != p.Receipt && p.Execute != p.Receipt
}

type EntryChallenge struct {
	Environment, Origin, Action, Operation string
	Token                                  DeviceToken
	Handles                                m3flow.EntryHandles
	RequestTag, Certificate, HeaderHash    [32]byte
}

// SignedSession identifies an existing protected ticket without its secret.
// RegistryVault and the live A3 projection must agree under transaction locks.
type SignedSession struct {
	Device, Installation string
	Epoch, Revision      uint64
	Digest               [32]byte
}

// EntryDecision is the immutable output of the protected issuer. References
// here must be opaque server IDs. It contains no provider proof, raw phone,
// bearer, pending session, OTP, PIN or registration envelope.
type EntryDecision struct {
	Challenge                                         EntryChallenge
	AuthorizationID, ClaimID                          string
	Device, Installation, Lifetime                    string
	Platform                                          identity.Platform
	FromMicros, UntilMicros                           int64
	PolicyRevision, OwnerEpoch                        uint64
	Owner, EditedOwner                                identity.Owner
	PhoneIndex, EditedPhoneIndex                      string
	Request                                           identity.Request
	FlowVersion, Revision, ControlRevision            uint64
	OTP                                               identity.Binding
	IssueOperation                                    string
	Session                                           SignedSession
	NewSessionDigest, TargetSessionDigest, InfoDigest [32]byte
	UnlockClass, ProofRef, TargetRef, EditRef         string
	VerifyClaim, VerifyOperation                      string
	PINUntilMicros                                    int64
	QRBinding, Decision                               string
	RestartMode                                       RestartTurn
	RestartPin                                        restart.RecoveryPin
	RegisterID                                        string
}

type EntryApproval struct {
	Decision  EntryDecision
	Signature [ed25519.SignatureSize]byte
}

func (d EntryDecision) flowDeadline() bool {
	switch d.Challenge.Action {
	case "checkOTP", "beginEdit", "changeIdentity", "createQR", "approveQR", "claimQR":
		return true
	}
	return false
}

// The device signs the exact unlock body. Refresh has no revision field.
// Both use an independently issued previous installation counter. Neither
// the authenticated session nor a fresh flow can seed that counter.
func (d EntryDecision) controlBound() bool {
	h := d.Challenge.Handles
	switch d.Challenge.Action {
	case "unlock":
		return d.ControlRevision > 0 && d.ControlRevision < 9007199254740991 && h.Revision == d.ControlRevision &&
			d.Revision > 0 && d.Revision <= 9007199254740991 && h.Proof != [32]byte{} &&
			(d.UnlockClass == "session" && h.Bearer != [32]byte{} && h.FlowProof == [32]byte{} && d.Session.Revision == d.Revision && d.FlowVersion == 0 ||
				(d.UnlockClass == "login" || d.UnlockClass == "qr") && h.FlowProof != [32]byte{} && h.Bearer == [32]byte{} && d.FlowVersion == d.Revision && d.Session == (SignedSession{}))
	case "refreshLocked":
		return d.ControlRevision > 0 && d.ControlRevision < 9007199254740991 && h.Revision == 0 &&
			h.Bearer != [32]byte{} && h.FlowProof == [32]byte{} && h.Proof == [32]byte{} &&
			d.Revision > 0 && d.Revision <= 9007199254740991 && d.Session.Revision == d.Revision && d.FlowVersion == 0
	default:
		return d.ControlRevision == 0
	}
}

// EntryDecisionBytes is for independent issuer implementations. The signed
// byte representation is deterministic. Times are UTC microseconds.
func EntryDecisionBytes(d EntryDecision) ([]byte, error) {
	restart := d.Challenge.Action == "restart" || d.Challenge.Action == "restartAccount"
	h := d.Challenge.Handles
	if !d.controlBound() || !entryOperation(d.Challenge.Operation) || !d.validStart() || restart != (h.RestartProofTag != [32]byte{}) || restart != (h.Receipt != [32]byte{}) ||
		restart && (h.Proof != [32]byte{} || h.Generation == 0 || h.Generation != d.Owner.Generation) ||
		d.flowDeadline() && d.Request.Until.IsZero() ||
		!d.Request.Until.IsZero() && (d.Request.Until.Location() != time.UTC || d.Request.Until.Nanosecond()%1000 != 0) {
		return nil, identity.Denied
	}
	raw, err := json.Marshal(struct {
		Domain   string
		Decision EntryDecision
	}{"ut.entry.execute.v1", d})
	if err != nil || len(raw) > 8192 {
		return nil, identity.Denied
	}
	return raw, nil
}

func (p EntryPins) challenge(ctx context.Context, e m3flow.EntryEvidence, t DeviceToken, c InstallationCertificate) (EntryChallenge, error) {
	var zero EntryChallenge
	if !p.valid() || ownerNil(ctx) || ctx.Err() != nil {
		return zero, identity.Unavailable
	}
	body, err := InstallationBytes(c)
	if err != nil {
		return zero, identity.Denied
	}
	key, err := p.BindingKey(ctx)
	defer clear(key[:])
	if err != nil || key == [32]byte{} || ctx.Err() != nil || !p.Installation.Current() || ctx.Err() != nil {
		return zero, identity.Unavailable
	}
	handles, err := m3flow.ProtectedEntryHandles(e, key)
	if err != nil {
		return zero, identity.Denied
	}
	in := entryDeviceRequest(e)
	defer clear(in.Body)
	hash := deviceRequestDigest(in, t)
	defer clear(hash[:])
	h := hmac.New(sha256.New, key[:])
	h.Write([]byte("ut.entry.request.v1\x00"))
	h.Write(hash[:])
	return EntryChallenge{Environment: c.Environment, Origin: c.Origin, Action: e.Operation, Operation: e.Key,
		Token: t, Handles: handles, RequestTag: [32]byte(h.Sum(nil)), Certificate: sha256.Sum256(body), HeaderHash: sha256.Sum256([]byte(e.Device))}, nil
}

func entryDeviceRequest(e m3flow.EntryEvidence) DeviceRequest {
	return DeviceRequest{Family: "entry", Operation: e.Operation, Method: e.Method, URI: e.AbsoluteURI,
		Key: e.Key, Bearer: e.Bearer, Flow: e.Flow, Receipt: e.Receipt, Body: []byte(e.Body)}
}

func (p EntryPins) verify(a EntryApproval, expected EntryChallenge, c InstallationCertificate, at time.Time) (identity.EntryWitness, error) {
	var zero identity.EntryWitness
	d := a.Decision
	cert, err := InstallationBytes(c)
	if err != nil || at.IsZero() || c.Environment != "staging" || c.Origin != p.Installation.Origin ||
		expected.Certificate != sha256.Sum256(cert) || expected.Token.KeyID != sha256.Sum256(c.Point[:]) ||
		expected.Token.Nonce == [32]byte{} || expected.RequestTag == [32]byte{} || expected.HeaderHash == [32]byte{} {
		return zero, identity.Denied
	}
	raw, err := EntryDecisionBytes(d)
	defer clear(raw)
	if err != nil || !p.valid() || d.Challenge != expected || expected.Environment != "staging" || expected.Origin != p.Installation.Origin ||
		d.Device != c.Device || d.Platform != c.Platform || d.Installation != c.Installation || d.Lifetime != c.Lifetime ||
		!otpBudgetID.MatchString(d.AuthorizationID) || !otpBudgetID.MatchString(d.ClaimID) || d.ClaimID == expected.Operation ||
		d.AuthorizationID == d.ClaimID || d.PolicyRevision == 0 || d.PolicyRevision > 9007199254740991 ||
		!ed25519.Verify(p.Execute[:], raw, a.Signature[:]) {
		return zero, identity.Denied
	}
	issued := expected.Token.Issued
	if issued <= 0 || issued > 253402300799 || d.FromMicros < issued*1e6 || d.FromMicros < c.FromMicros ||
		d.UntilMicros <= d.FromMicros || d.UntilMicros > c.UntilMicros || d.UntilMicros > issued*1e6+p.MaxProof.Microseconds() ||
		at.UnixMicro() < d.FromMicros || at.UnixMicro() >= d.UntilMicros {
		return zero, identity.Expired
	}
	hash := sha256.Sum256(raw)
	until := time.UnixMicro(d.UntilMicros).UTC()
	var flowUntil time.Time
	if d.flowDeadline() {
		// Request.Until is signed. ManagedFlow.Check also compares it with
		// the encrypted live flow while holding the mutation's row lock.
		flowUntil = d.Request.Until
		if !at.Before(flowUntil) || flowUntil.UnixMicro() <= d.FromMicros {
			return zero, identity.Expired
		}
		if flowUntil.Before(until) {
			until = flowUntil
		}
	}
	var restartRead string
	switch d.RestartMode {
	case 0:
		if expected.Action == "restart" || expected.Action == "restartAccount" {
			return zero, identity.Denied
		}
	case InspectRestart:
		if expected.Action != "restart" {
			return zero, identity.Denied
		}
		restartRead = "inspect"
	case RecoverRestart:
		if expected.Action != "restart" && expected.Action != "restartAccount" {
			return zero, identity.Denied
		}
		restartRead = "recover"
	case DispatchRestart:
		if expected.Action != "restartAccount" {
			return zero, identity.Denied
		}
	default:
		return zero, identity.Denied
	}
	return identity.EntryWitness{RestartRead: restartRead, ControlRevision: d.ControlRevision, Environment: expected.Environment, AuthorizationID: d.AuthorizationID, ClaimID: d.ClaimID,
		Operation: expected.Operation, Action: expected.Action, Device: d.Device, Installation: d.Installation,
		Binding: base64.RawURLEncoding.EncodeToString(hash[:]), KeyID: expected.Token.KeyID, Nonce: expected.Token.Nonce,
		RequestTag: expected.RequestTag, Certificate: expected.Certificate, PolicyRevision: d.PolicyRevision, Until: until, ValidUntil: until, FlowUntil: flowUntil}, nil
}
