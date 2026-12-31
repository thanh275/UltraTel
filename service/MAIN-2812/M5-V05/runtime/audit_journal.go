package m5runtime

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"slices"
	"time"
)

// All keys are pinned by the provisioner outside the business databases.
// The three existing receiver keys never authorize a W7 append or a read.
type AuditPins struct {
	ReceiptPins
	CommandPhase, ControlPhase, NoticePhase, BackupPhase, Journal ed25519.PublicKey
}

func (p AuditPins) key(phase string) ed25519.PublicKey {
	switch phase {
	case "command":
		return p.CommandPhase
	case "control":
		return p.ControlPhase
	case "notice":
		return p.NoticePhase
	case "backup":
		return p.BackupPhase
	}
	return nil
}
func (p AuditPins) freeze() (AuditPins, bool) {
	seen := map[string]bool{}
	for _, k := range []*ed25519.PublicKey{&p.Control, &p.Notice, &p.Mac, &p.CommandPhase, &p.ControlPhase, &p.NoticePhase, &p.BackupPhase, &p.Journal} {
		if len(*k) != ed25519.PublicKeySize || bytes.Equal(*k, make([]byte, ed25519.PublicKeySize)) || seen[string(*k)] {
			return AuditPins{}, false
		}
		seen[string(*k)] = true
		*k = bytes.Clone(*k)
	}
	return p, label.MatchString(p.Environment)
}

// Rights come from a live, authenticated supervisor, never from a request.
// Each endpoint is bound to one role, phase, environment and grant generation.
// Provision distinct authenticated principals for read, append and reconciliation.
type AuditGrant struct {
	Environment, Phase, Role, Principal string
	Generation                          uint64
	Until                               time.Time
}
type AuditRights func(context.Context) (AuditGrant, error)

func (g AuditGrant) valid(env, phase, role string) bool {
	return g.Environment == env && g.Phase == phase && g.Role == role && label.MatchString(g.Principal) &&
		g.Generation > 0 && g.Until.After(time.Now())
}

func (v AuditClaim) valid() bool {
	if v.Domain != "UltraTel/W7/claim/v1" || !label.MatchString(v.Environment) || v.At.Location() != time.UTC || v.At.IsZero() || v.At.After(time.Now()) {
		return false
	}
	for _, d := range []string{v.Key, v.ActorHash, v.TargetHash, v.ChangeHash, v.FactHash} {
		if !digest.MatchString(d) {
			return false
		}
	}
	if !slices.Contains([]string{"abuse", "security", "operations", "review", "release", "capacity", "incident", "compliance"}, v.Reason) {
		return false
	}
	notice := v.Action == "notice.one" || v.Action == "notice.all"
	backup := v.Action == "backup.run"
	control := slices.Contains([]string{"account.lock", "account.unlock", "account.revoke", "account.terminate", "group.lock", "group.unlock", "registration.approve", "registration.reject", "quota.clear", "quota.override", "quota.default", "registration.set", "maintenance.set", "backup.schedule", "release.set", "ttl.set"}, v.Action)
	final := v.Outcome == "delivered" || v.Outcome == "failed"
	switch v.Phase {
	case "command":
		return control && v.Outcome == "committed" || (notice || backup) && v.Outcome == "queued"
	case "control":
		return control && final
	case "notice":
		return notice && final
	case "backup":
		return backup && v.Outcome == "verified"
	}
	return false
}

type AuditReadBody struct {
	Domain string
	Nonce  [32]byte
	Record AuditRecord
}
type AuditReadback struct {
	Body      AuditReadBody
	Signature []byte
}

// This service belongs in the independent operator's domain. Only its
// authenticated peer adapters travel to the reconciler. Never hand it the D1
// or N1 pool. The signer is supplied exclusively to a read endpoint.
type AuditJournal struct {
	store  *AuditStore
	pins   AuditPins
	rights AuditRights
	grant  AuditGrant
	signer crypto.Signer
}

func NewAuditJournal(ctx context.Context, s *AuditStore, p AuditPins, rights AuditRights, signer crypto.Signer) (*AuditJournal, error) {
	pins, ok := p.freeze()
	if !ok || s == nil || s.original == nil || rights == nil || ctx == nil || ctx.Err() != nil {
		return nil, unavailable
	}
	g, err := rights(ctx)
	if err != nil || ctx.Err() != nil || pins.key(g.Phase) == nil || !g.valid(p.Environment, g.Phase, g.Role) {
		return nil, unavailable
	}
	switch g.Role {
	case "append":
		if signer != nil {
			return nil, unavailable
		}
	case "read":
		if signer == nil {
			return nil, unavailable
		}
		pub, ok := signer.Public().(ed25519.PublicKey)
		if !ok || !bytes.Equal(pub, pins.Journal) {
			return nil, unavailable
		}
	default:
		return nil, unavailable
	}
	return &AuditJournal{s, pins, rights, g, signer}, nil
}
func (j *AuditJournal) allows(ctx context.Context, role string) bool {
	if j == nil || j.rights == nil || ctx == nil || ctx.Err() != nil || j.grant.Role != role {
		return false
	}
	g, err := j.rights(ctx)
	return err == nil && g == j.grant && g.valid(j.pins.Environment, j.grant.Phase, role) && ctx.Err() == nil
}
func (j *AuditJournal) Grant(ctx context.Context) (AuditGrant, error) {
	if j == nil || !j.allows(ctx, j.grant.Role) {
		return AuditGrant{}, unavailable
	}
	return j.grant, nil
}

func (j *AuditJournal) verified(r AuditRecord) bool {
	v := r.Claim
	return v.Environment == j.pins.Environment && v.Phase == j.grant.Phase && v.valid() && verifyRecord(j.pins.key(v.Phase), v, r.Approval)
}
func (j *AuditJournal) Append(ctx context.Context, r AuditRecord) error {
	if !j.allows(ctx, "append") || len(r.Approval) != ed25519.SignatureSize {
		return unavailable
	}
	r.Approval = bytes.Clone(r.Approval)
	if !j.verified(r) {
		return unavailable
	}
	raw, err := json.Marshal(r)
	if err != nil || !j.allows(ctx, "append") {
		return unavailable
	}
	saved, err := j.store.Put(ctx, r.Claim.Key, raw)
	if err != nil || !bytes.Equal(saved, raw) || !j.allows(ctx, "append") {
		return unavailable
	}
	return nil
}
func (j *AuditJournal) Read(ctx context.Context, key string, nonce [32]byte) (AuditReadback, error) {
	bad := AuditReadback{}
	if !j.allows(ctx, "read") || nonce == ([32]byte{}) || !digest.MatchString(key) {
		return bad, unavailable
	}
	data, err := j.store.Get(ctx, key)
	var r AuditRecord
	if err != nil || json.Unmarshal(data, &r) != nil || r.Claim.Key != key || !j.verified(r) {
		return bad, unavailable
	}
	raw, err := json.Marshal(r)
	if err != nil || !bytes.Equal(raw, data) || !j.allows(ctx, "read") {
		return bad, unavailable
	}
	body := AuditReadBody{"UltraTel/W7/read/v1", nonce, r}
	message, err := json.Marshal(body)
	if err != nil {
		return bad, unavailable
	}
	sig, err := j.signer.Sign(rand.Reader, message, crypto.Hash(0))
	if err != nil || !verifyRecord(j.pins.Journal, body, sig) || !j.allows(ctx, "read") {
		return bad, unavailable
	}
	return AuditReadback{body, sig}, nil
}
