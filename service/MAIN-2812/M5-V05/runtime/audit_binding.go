package m5runtime

import (
	"bytes"
	"context"
	"crypto/rand"
	"slices"
	"time"

	"ultratel.local/chat/internal/admin"
	"ultratel.local/chat/internal/backup"
)

// AuditKey identifies the logical effect. Never include mutable fields (outcome,
// payload, signature, target, time) in the deduplication key. A conflicting
// retry must collide, not create a new record. Command status is a value.
func AuditKey(environment, phase string, e admin.Event) (string, error) {
	if e.Environment != environment || !label.MatchString(environment) || !shortID.MatchString(e.ID) && !(phase == "backup" && digest.MatchString(e.ID)) {
		return "", unavailable
	}
	switch phase {
	case "command":
		if e.Recipient.ID != "" || e.Recipient.Generation != 0 {
			return "", unavailable
		}
	case "control", "notice", "backup":
		if routeReceipt(e) != phase {
			return "", unavailable
		}
	default:
		return "", unavailable
	}
	return payloadDigest([]any{"UltraTel/W7/key/v1", environment, phase, e.ID, e.Recipient.ID, e.Recipient.Generation})
}

// The authorized phase provider resolves an existing independent observation.
// It never receives local payloads, text, proofs, or instructions to sign them.
type AuditAuthority interface {
	Lookup(context.Context, string, string, string) (AuditProof, error)
}
type AuditProof struct {
	Final      Final
	Signature  []byte
	Completion *BackupCompletion
	Approval   []byte
}

// AuditClaim is the exact JSON object attested by the phase authority.
// No raw actor or user identifier, notice, backup manifest or admin text
// leaves its original domain. Opening a record requires authorized local facts.
type AuditClaim struct {
	Domain, Environment, Phase, Key, Action, Outcome    string
	ActorHash, TargetHash, Reason, ChangeHash, FactHash string
	At                                                  time.Time
}
type AuditRecord struct {
	Claim    AuditClaim
	Approval []byte
}
type AuditPeer interface {
	Grant(context.Context) (AuditGrant, error)
	Append(context.Context, AuditRecord) error
	Read(context.Context, string, [32]byte) (AuditReadback, error)
}

type AuditBinding struct {
	phase                  string
	pins                   AuditPins
	authority              AuditAuthority
	writer, reader         AuditPeer
	rights                 AuditRights
	grant                  AuditGrant
	appendGrant, readGrant AuditGrant
}

func NewAuditBinding(ctx context.Context, phase string, p AuditPins, authority AuditAuthority, writer, reader AuditPeer, rights AuditRights) (*AuditBinding, error) {
	pins, ok := p.freeze()
	if !ok || pins.key(phase) == nil || authority == nil || writer == nil || reader == nil || rights == nil || ctx == nil || ctx.Err() != nil {
		return nil, unavailable
	}
	grant, err := rights(ctx)
	if err != nil || !grant.valid(p.Environment, phase, "reconcile") || ctx.Err() != nil {
		return nil, unavailable
	}
	wg, e1 := writer.Grant(ctx)
	rg, e2 := reader.Grant(ctx)
	if e1 != nil || e2 != nil || !wg.valid(p.Environment, phase, "append") || !rg.valid(p.Environment, phase, "read") ||
		wg.Principal == rg.Principal || wg.Principal == grant.Principal || rg.Principal == grant.Principal || ctx.Err() != nil {
		return nil, unavailable
	}
	return &AuditBinding{phase, pins, authority, writer, reader, rights, grant, wg, rg}, nil
}

func (b *AuditBinding) live(ctx context.Context) bool {
	if b == nil || b.rights == nil || ctx == nil || ctx.Err() != nil {
		return false
	}
	g, err := b.rights(ctx)
	if err != nil || g != b.grant || !g.valid(b.pins.Environment, b.phase, "reconcile") {
		return false
	}
	wg, e1 := b.writer.Grant(ctx)
	rg, e2 := b.reader.Grant(ctx)
	return e1 == nil && e2 == nil && wg == b.appendGrant && rg == b.readGrant && wg.valid(g.Environment, b.phase, "append") && rg.valid(g.Environment, b.phase, "read") && ctx.Err() == nil
}

// Reconcile never calls Deliver, changes a business status or replays an
// effect. A lost Append reply is resolved by a fresh signed read. Only the
// exact matching durable record is success, including after a process restart.
func (b *AuditBinding) Reconcile(ctx context.Context, row AuditRow) (AuditReadback, error) {
	fail := AuditReadback{}
	if !b.live(ctx) {
		return fail, unavailable
	}
	key, err := AuditKey(b.pins.Environment, b.phase, row.Event)
	if err != nil {
		return fail, unavailable
	}
	proof, err := b.authority.Lookup(ctx, b.pins.Environment, b.phase, key)
	if err != nil || !b.live(ctx) {
		return fail, unavailable
	}
	claim, err := b.claim(row, proof, key)
	if err != nil || !verifyRecord(b.pins.key(b.phase), claim, proof.Approval) {
		return fail, unavailable
	}
	approval := bytes.Clone(proof.Approval)
	if !b.live(ctx) {
		return fail, unavailable
	}
	// Never retry the append here. Read back even on an ambiguous transport error.
	_ = b.writer.Append(ctx, AuditRecord{claim, bytes.Clone(approval)})
	if !b.live(ctx) {
		return fail, unavailable
	}
	var nonce [32]byte
	if _, err = rand.Read(nonce[:]); err != nil {
		return fail, unavailable
	}
	out, err := b.reader.Read(ctx, key, nonce)
	if err != nil || out.Body.Domain != "UltraTel/W7/read/v1" || out.Body.Nonce != nonce ||
		out.Body.Record.Claim != claim || !bytes.Equal(out.Body.Record.Approval, approval) ||
		!verifyRecord(b.pins.Journal, out.Body, out.Signature) || !b.live(ctx) {
		return fail, unavailable
	}
	return out, nil
}

func (b *AuditBinding) claim(row AuditRow, p AuditProof, key string) (AuditClaim, error) {
	e := row.Event
	bad := AuditClaim{}
	e.Created = e.Created.UTC()
	if e.Created.IsZero() || e.Created.After(time.Now()) || e.Revision < 1 || e.Revision > 9007199254740991 || !label.MatchString(e.Target) {
		return bad, unavailable
	}
	v := AuditClaim{Domain: "UltraTel/W7/claim/v1", Environment: e.Environment, Phase: b.phase, Key: key, Action: e.Topic, Outcome: row.Outcome}
	v.TargetHash, _ = payloadDigest([]string{e.Environment, e.Target})
	if b.phase == "command" {
		if p.Final != (Final{}) || len(p.Signature) != 0 || p.Completion != nil || !row.At.Equal(e.Created) || !digest.MatchString(row.Binding) ||
			!label.MatchString(row.Actor) || row.Change == "" || !slices.Contains([]string{"abuse", "security", "operations", "review", "release", "capacity", "incident", "compliance"}, row.Reason) {
			return bad, unavailable
		}
		switch e.Topic {
		case "notice.all", "registration.set", "maintenance.set", "quota.default", "backup.schedule", "backup.run":
			if e.Target != "system" {
				return bad, unavailable
			}
		case "release.set", "ttl.set":
			if routeReceipt(e) != "control" {
				return bad, unavailable
			}
		}
		v.At = e.Created
		v.ActorHash, _ = payloadDigest([]string{e.Environment, row.Actor})
		v.ChangeHash, _ = payloadDigest(row.Change)
		v.Reason = row.Reason
		v.FactHash, _ = payloadDigest([]any{e, row.Outcome, row.Binding, v.ActorHash, v.Reason, v.ChangeHash})
	} else {
		f := p.Final
		if f.Domain != "UltraTel/D1/final/v1" || !sameEvent(e, f.Event) || f.At.Before(e.Created) || f.At.After(time.Now()) || f.Outcome != row.Outcome {
			return bad, unavailable
		}
		signer := b.pins.Control
		if b.phase == "notice" {
			signer = b.pins.Notice
			if !digest.MatchString(row.Payload) || row.Payload != f.PayloadSHA256 || !row.At.Equal(f.At) || !bytes.Equal(row.Signature, p.Signature) {
				return bad, unavailable
			}
		} else if b.phase == "backup" {
			signer = b.pins.Mac
			if !backupMatches(row, p) {
				return bad, unavailable
			}
		} else if f.PayloadSHA256 != "" {
			return bad, unavailable
		}
		if b.phase != "backup" && p.Completion != nil || !verifyRecord(signer, f, p.Signature) {
			return bad, unavailable
		}
		v.At = f.At.UTC()
		v.ActorHash, _ = payloadDigest([]string{e.Environment, "worker", b.phase})
		v.ChangeHash, _ = payloadDigest([]string{f.Outcome, f.PayloadSHA256})
		v.Reason = "operations"
		v.FactHash, _ = payloadDigest([]any{f, p.Signature})
	}
	if !v.valid() {
		return bad, unavailable
	}
	return v, nil
}

func backupMatches(row AuditRow, p AuditProof) bool {
	if p.Completion == nil || row.Outcome != "verified" || !digest.MatchString(row.Binding) || row.Binding != p.Final.PayloadSHA256 {
		return false
	}
	c := *p.Completion
	m, err := backup.Seal(c.Pin)
	if err != nil {
		return false
	}
	c.Pin.Manifest = m
	hash, err := payloadDigest(c)
	r, s := c.Receipt, c.Schedule
	return err == nil && hash == row.Binding && m.Environment == row.Event.Environment && r.Environment == m.Environment &&
		m.ID == r.Snapshot && r.Snapshot == row.Snapshot && m.Ledger == r.Watermark && r.Watermark == row.Watermark &&
		len(m.Items) == r.Items && r.Items == row.Items && m.Bytes == r.Bytes && r.Bytes == row.Bytes &&
		m.At.Equal(row.Captured) && !m.At.Before(row.Event.Created) && !m.At.After(r.At) &&
		r.At.Equal(row.At) && r.At.Equal(p.Final.At) && m.At.After(s.Previous) && s.Previous.Location() == time.UTC &&
		s.EveryHours >= 1 && s.EveryHours <= 8760 && s.KeepDays >= 1 && s.KeepDays <= 36500
}

// AuditSweep preserves page progress on missing evidence. Counts describe this
// pass only. An exhausted cursor starts a new sweep including late commits.
type AuditSweep struct {
	Selected, Confirmed, Pending int
	Next                         AuditPage
}
type AuditSource interface {
	Page(context.Context, string, AuditPage, int) ([]AuditRow, AuditPage, error)
}

func (b *AuditBinding) Sweep(ctx context.Context, src AuditSource, after AuditPage, limit int) (AuditSweep, error) {
	var out AuditSweep
	if !b.live(ctx) || src == nil || limit < 1 || limit > 64 {
		return out, unavailable
	}
	rows, next, err := src.Page(ctx, b.phase, after, limit)
	if err != nil || !b.live(ctx) || len(rows) > limit || next.More() && (len(rows) == 0 || next == after) {
		return out, unavailable
	}
	out.Next = next
	out.Selected = len(rows)
	out.Pending = out.Selected
	for _, row := range rows {
		if !b.live(ctx) {
			return out, unavailable
		}
		if _, err := b.Reconcile(ctx, row); err == nil {
			out.Confirmed++
			out.Pending--
		}
	}
	if out.Pending > 0 || !b.live(ctx) {
		return out, unavailable
	}
	return out, nil
}
