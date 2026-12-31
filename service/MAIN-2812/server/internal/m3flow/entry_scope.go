package m3flow

import (
	"crypto/hmac"
	"crypto/sha256"
	"strings"
	"unicode/utf8"

	c "ultratel.local/chat/internal/chatcore"
)

// EntryScope is short-lived inside protected admission. Raw proofs,
// credentials, registration envelopes and phone numbers never leave the
// strict parser. The issuer is responsible for the exact keyed input mapping.
type EntryScope struct {
	Purpose, Platform, Flow, Challenge, Channel, Binding, Decision string
	Revision, Generation                                           uint64
	Destination, Target                                            bool
}

// InspectEntry enforces the same wire grammar for internal route adapters.
// It does not grant authority or accept an alternate action or origin.
func InspectEntry(e EntryEvidence, origin string) (EntryScope, error) {
	var zero EntryScope
	path := map[string]string{"startAuth": "/v1/auth/start", "sendOTP": "/v1/auth/otp/send",
		"checkOTP": "/v1/auth/otp/check", "register": "/v1/auth/register", "createQR": "/v1/auth/qr",
		"approveQR": "/v1/auth/qr/approve", "claimQR": "/v1/auth/qr/claim", "cancelAuth": "/v1/auth/cancel",
		"unlock": "/v1/access/unlock", "restart": "/v1/account/restarts", "beginEdit": "/v1/profile/edits",
		"changeIdentity": "/v1/profile", "refreshLocked": "/v1/access/control", "restartAccount": "/v1/account/restarts/commit"}[e.Operation]
	method := "POST"
	if e.Operation == "changeIdentity" {
		method = "PATCH"
	}
	if path == "" || !validSessionOrigin(origin) || e.AbsoluteURI != origin+path || e.Method != method ||
		!privateHeaderValid(e.Device, 8192) || !privateHeaderValid(e.Key, 256) {
		return zero, c.Invalid
	}
	for _, value := range []string{e.Bearer, e.Flow, e.Receipt} {
		if value != "" && (!privateHeaderValid(value, 8192) || strings.Contains(value, ",")) {
			return zero, c.Invalid
		}
	}
	fields, err := e.commandFields()
	if err != nil {
		return zero, c.Invalid
	}
	text := func(name string) string { v, _ := fields[name].(string); return v }
	number := func(name string) uint64 { v, _ := fields[name].(int64); return uint64(v) }
	var session, flow, receipt bool
	switch e.Operation {
	case "sendOTP", "checkOTP", "register", "cancelAuth":
		flow = true
	case "approveQR", "beginEdit", "refreshLocked":
		session = true
	case "changeIdentity":
		session, flow = true, true
	case "restart", "restartAccount":
		receipt = true
	case "unlock":
		flow = text("flow_id") != ""
		session = !flow
	}
	if session != (e.Bearer != "") || flow != (e.Flow != "") || receipt != (e.Receipt != "") {
		return zero, c.Denied
	}
	return EntryScope{Purpose: text("purpose"), Platform: text("platform"), Flow: text("flow_id"),
		Challenge: text("challenge_id"), Channel: text("channel"), Binding: text("binding"), Decision: text("decision"),
		Revision: number("revision"), Generation: number("generation"), Destination: text("destination_ref") != "", Target: text("target_ref") != ""}, nil
}

// CheckEntryReferences lets only the admission boundary map a raw public
// selector to the signed opaque reference. No credential envelope is passed.
func CheckEntryReferences(e EntryEvidence, check func(string, string) error) error {
	if check == nil {
		return c.Unavailable
	}
	fields, err := e.commandFields()
	if err != nil {
		return c.Invalid
	}
	for _, name := range []string{"device_public_id", "phone", "destination_ref", "target_ref"} {
		if value, ok := fields[name].(string); ok && check(name, value) != nil {
			return c.Denied
		}
	}
	return nil
}

// EntryHandles lets the protected issuer look up its existing issued
// state and verify any supplied envelopes without retaining credentials.
// Each nonempty field gets its own domain, even if two values are equal.
// Handles are not proofs. The device challenge also covers the exact body.
type EntryHandles struct {
	Purpose, Platform, Channel                                            string
	Revision, Generation                                                  uint64
	Bearer, FlowProof, Receipt, FlowID, ChallengeID                       [32]byte
	Proof, Credentials, RestartProofTag, Phone, Device                    [32]byte
	Destination, Target, DisplayName, Username, Invite, Binding, Decision [32]byte
}

// EntryFieldTag is shared with the trusted in-process issuer. Names are
// wire field names, plus bearer, flow_proof and operation_proof. An absent
// field never generates a valid tag. The issuer must protect these tags.
func EntryFieldTag(key [32]byte, name, value string) [32]byte {
	defer clear(key[:])
	if key == [32]byte{} || name == "" || strings.ContainsRune(name, 0) || len(name) > 64 || value == "" || len(value) > 4*8192 || !utf8.ValidString(value) || utf8.RuneCountInString(value) > 8192 {
		return [32]byte{}
	}
	h := hmac.New(sha256.New, key[:])
	h.Write([]byte("ut.entry.field.v1\x00staging\x00" + name + "\x00"))
	raw := []byte(value)
	defer clear(raw)
	h.Write(raw)
	return [32]byte(h.Sum(nil))
}

func ProtectedEntryHandles(e EntryEvidence, key [32]byte) (EntryHandles, error) {
	defer clear(key[:])
	if key == [32]byte{} {
		return EntryHandles{}, c.Denied
	}
	fields, err := e.commandFields()
	if err != nil {
		return EntryHandles{}, c.Invalid
	}
	text := func(name string) string { v, _ := fields[name].(string); return v }
	number := func(name string) uint64 { v, _ := fields[name].(int64); return uint64(v) }
	tag := func(name string) [32]byte { return EntryFieldTag(key, name, text(name)) }
	return EntryHandles{
		Purpose: text("purpose"), Platform: text("platform"), Channel: text("channel"), Revision: number("revision"), Generation: number("generation"),
		Bearer: EntryFieldTag(key, "bearer", e.Bearer), FlowProof: EntryFieldTag(key, "flow_proof", e.Flow),
		Receipt: EntryFieldTag(key, "operation_proof", e.Receipt), FlowID: tag("flow_id"), ChallengeID: tag("challenge_id"),
		Proof: tag("proof"), Credentials: tag("credential_envelopes"), RestartProofTag: tag("protected_authorization"),
		Phone: tag("phone"), Device: tag("device_public_id"), Destination: tag("destination_ref"), Target: tag("target_ref"),
		DisplayName: tag("display_name"), Username: tag("username"), Invite: tag("invite_ref"), Binding: tag("binding"), Decision: tag("decision"),
	}, nil
}
