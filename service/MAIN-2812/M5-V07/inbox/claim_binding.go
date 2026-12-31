package inbox

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"time"
	"unicode/utf8"

	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/control"
	"ultratel.local/chat/internal/devices"
	"ultratel.local/chat/internal/identity"
	r "ultratel.local/chat/m5runtime"
)

type ClaimKey struct{ Environment, Flow, Operation string }

// Use only the A1 transaction. No clear PIN, network, logging, delivery or commit.
type PairCheck func(context.Context, *sql.Tx, ClaimKey, identity.Request, identity.Registration, string) error

// Read the receipt bound to the exact authenticated original inputs, not just its ID.
type ReceiptCheck func(context.Context, *sql.Tx, ClaimKey) (identity.Step, error)

type claimBinding struct {
	ctx              context.Context
	key              ClaimKey
	store            RegistrationStore
	pair             PairCheck
	receipt          ReceiptCheck
	tx               *sql.Tx
	called, verified bool
	old              identity.Owner
	profile          identity.Registration
	device           string
	platform         identity.Platform
	session          [32]byte
}

// One binding per operation. A nil error is not authority to deliver a ticket.
func CommitBoundRegistration(ctx context.Context, db *sql.DB, catalog *r.CatalogTrust, key ClaimKey, store RegistrationStore, pair PairCheck, receipt ReceiptCheck) error {
	if ctx == nil || ctx.Err() != nil || db == nil || catalog == nil || store == nil || pair == nil || receipt == nil || !token.MatchString(key.Environment) || !token.MatchString(key.Flow) || !token.MatchString(key.Operation) {
		return c.Denied
	}
	s, err := r.RegistrationService(db, catalog)
	if err != nil || s.Environment != key.Environment {
		return c.Unavailable
	}
	b := &claimBinding{ctx: ctx, key: key, store: store, pair: pair, receipt: receipt}
	w := EnrollmentWriter{Primary: db, Environment: s.Environment, Trust: s.Trust, Authority: b, Store: b}
	return w.CommitRegistration(ctx, key.Flow, key.Operation)
}

func (b *claimBinding) Claim(ctx context.Context, tx *sql.Tx, env, flow, op string) (control.Snapshot, control.Enroll, bool, error) {
	var zero control.Snapshot
	var none control.Enroll
	if b.called || tx == nil || ctx == nil || ctx.Err() != nil || b.key != (ClaimKey{env, flow, op}) {
		return zero, none, false, c.Denied
	}
	b.called = true
	// The store locks subject, flow and receipt and checks the full input binding.
	s, in, replay, err := b.store.Claim(ctx, tx, env, flow, op)
	if err != nil || ctx.Err() != nil {
		return zero, none, false, c.Denied
	}
	if replay {
		step, err := b.receipt(ctx, tx, b.key)
		if err != nil || ctx.Err() != nil || (step != identity.Pending && step != identity.Done) {
			return zero, none, false, c.Stale
		}
		return zero, none, true, nil
	}
	if in.Operation != op || in.Session == "" || in.Policy != (identity.Policy{}) || !token.MatchString(in.Device) || !token.MatchString(in.Profile.NewID) || !utf8.ValidString(in.Profile.DisplayName) || !utf8.ValidString(in.Profile.Username) || !s.Flow.MatchesRegistration(flow) || !s.Flow.MatchesDevice(in.Device, in.Info.Platform) {
		return zero, none, false, c.Denied
	}
	b.tx, b.old, b.profile = tx, s.Registry.Owner, in.Profile
	b.device, b.platform, b.session = in.Device, in.Info.Platform, sha256.Sum256([]byte(in.Session))
	s.Registry = s.Registry.Copy()
	return s, in, false, nil
}

func (b *claimBinding) ValidateRotation(identity.Grant, uint64) error { return c.Denied }
func (b *claimBinding) ValidatePair(q identity.Request, p identity.Registration, mail string) error {
	if b.tx == nil || b.verified || b.ctx.Err() != nil || q.FlowID != b.key.Flow || p != b.profile || q.Device != b.device || q.Platform != b.platform || mail == "" || q.PhoneRef == "" || (q.Purpose != identity.Signup && q.Purpose != identity.Replace) || b.pair(b.ctx, b.tx, b.key, q, p, mail) != nil || b.ctx.Err() != nil {
		return c.Denied
	}
	b.verified = true
	return nil
}

func (b *claimBinding) validPlan(p control.RegistrationPlan) bool {
	t, i, reg := p.First, p.Intent, p.Registry
	if p.Expected != b.old || !p.Flow.MatchesDevice(b.device, b.platform) {
		return false
	}
	if p.Pending {
		return p.Flow.Step() == identity.Pending && p.Flow.MatchesRegistration(b.key.Flow) &&
			i == (identity.Commit{}) && t == (devices.Ticket{}) && !reg.EraseSet && reg.Owner == (identity.Owner{}) && len(reg.Machines) == 0
	}
	return p.Flow.Step() == identity.Done && i.FlowID == b.key.Flow && i.Profile == b.profile &&
		i.New.ID == b.profile.NewID && i.Supersedes == b.old.ID && i.RevokeOld == (b.old.ID != "") &&
		i.New.Generation == 1 && i.New.PinEpoch == 1 && i.New.Revision == 1 &&
		reg.Machines[b.device].Revision == 1 && reg.Machines[b.device].Info.Platform == b.platform &&
		reg.Owner == i.New && reg.EraseSet && len(reg.Machines) == 1 && t.Epoch == 1 &&
		t.Scope == reg.Scope(b.device) && sha256.Sum256([]byte(t.Session)) == b.session && reg.Authorize(t, time.Now().UTC())
}

func (b *claimBinding) StageRegistration(ctx context.Context, tx *sql.Tx, env, flow, op string, p control.RegistrationPlan) (string, time.Time, error) {
	var zero time.Time
	if tx == nil || tx != b.tx || !b.verified || ctx == nil || ctx.Err() != nil || b.key != (ClaimKey{env, flow, op}) || !b.validPlan(p) {
		return "", zero, c.Stale
	}
	b.tx = nil
	room, until, err := b.store.StageRegistration(ctx, tx, env, flow, op, p)
	if err != nil || ctx.Err() != nil {
		return "", zero, c.Unavailable
	}
	step, err := b.receipt(ctx, tx, b.key)
	if err != nil || ctx.Err() != nil || step != p.Flow.Step() ||
		(p.Pending && (room != "" || !until.IsZero())) ||
		(!p.Pending && (!token.MatchString(room) || !until.After(time.Now().UTC()))) {
		return "", zero, c.Stale
	}
	return room, until, nil
}
