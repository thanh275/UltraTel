package control

import (
	"context"
	"database/sql"
	"time"

	"ultratel.local/chat/internal/access"
	"ultratel.local/chat/internal/devices"
	"ultratel.local/chat/internal/identity"
)

// MobileBinding is trusted server state, never a wire payload. Input.Operation
// identifies the PIN attempt independently of the committed Verify operation.
type MobileBinding struct {
	Input           Input
	Owner           identity.Owner
	Installation    string
	Lifetime        string
	FlowID          string
	Challenge       string
	VerifyOperation string
}

func (b MobileBinding) key() mailBinding {
	return mailBinding{
		input: b.Input, owner: b.Owner,
		installation: b.Installation, lifetime: b.Lifetime,
		flowID: b.FlowID, challenge: b.Challenge, verify: b.VerifyOperation,
	}
}

// MobileReceipt contains the complete original binding and committed reply.
type MobileReceipt struct {
	Binding MobileBinding
	Reply   Result
}

// MobileProvider resolves protected state from authenticated DeviceBinding,
// current A3 authority and the committed flow, challenge and Verify journal.
// Bind must preserve the independently issued, single-use server NewSession.
// ReadBinding only retrieves the original binding by global operation ID,
// without issuing a session, claiming an attempt or requiring the PIN step.
// Hold revalidates the exact binding and fences the owner against synchronous
// cancellation, lifetime changes and revocation through Release. All nonnil
// resources transfer to the caller even when accompanied by an error.
type MobileProvider interface {
	Bind(context.Context, *sql.DB, string) (MobileBinding, error)
	ReadBinding(context.Context, *sql.DB, string) (MobileBinding, error)
	Hold(context.Context, *sql.DB, MobileBinding) (MobileDelivery, MobileBinding, error)
}

// MobileDelivery opens compatible transactions under the owner fence using
// the supplied context and primary. Return the canonical binding under lock.
// Fresh obtains the real MailPIN handed off by independently successful OTP
// Verify and a single-use verifier pinned to scope, PIN operation and current
// policy. Never reissue a write turn for a used or uncertain operation.
// Read opens only a durable read transaction, never a lagging replica or
// provisional journal. Give synchronously rechecks cancellation, authority,
// owner, device, installation and lifetime on the exact connection. Discard
// late results without forwarding or queuing. ACK proves neither commit nor
// delivery. Release relinquishes only the fence, independently of Close.
type MobileDelivery interface {
	Fresh(context.Context, *sql.DB, MobileBinding) (MobileLedger, MobileBinding, identity.MailPIN, access.Verifier, error)
	Read(context.Context, *sql.DB, MobileBinding) (MobileReadLedger, MobileBinding, error)
	Give(context.Context, MobileBinding, Result) error
	Release()
}

// MobileReadLedger keeps the transaction locks through the final checks.
// Live revalidates current authority, connection lifetime, canonical session,
// expiry and revocation and returns canonical time. Lookup reads the durable
// global operation journal, distinguishing absence from binding conflicts
// even after the flow leaves PIN. Close rolls back any uncommitted work.
type MobileReadLedger interface {
	Live(context.Context, MobileBinding) (Snapshot, time.Time, error)
	Lookup(context.Context, MobileBinding) (MobileReceipt, bool, error)
	Close()
}

// MobileLedger serializes the operation claim and journal with the locked
// state. ProjectionTx returns the exact still uncommitted serializable
// transaction held by Live and Commit, never a new connection or transaction.
// The ledger retains ownership. Close rolls back the projection on any failure.
// Commit must conditionally CAS exactly one expected operation under current
// authority and atomically persist the encrypted ledger including Next, Outbox
// and the full bound receipt. Commit must never overwrite authority.device.
// Keep committed state available for authoritative delivery checks.
// Never retry an uncertain commit or publish a result before durable commit.
type MobileLedger interface {
	MobileReadLedger
	ProjectionTx(context.Context, MobileBinding) (*sql.Tx, error)
	Commit(context.Context, MobileBinding, Mutation) error
}

// MobileProjection is an internal hook supplied only by the trusted host.
// It must use the supplied transaction without committing or rolling it back.
type MobileProjection func(context.Context, *sql.Tx, MobileBinding, devices.Registry, Mutation) error

// MobileAccess supplies the protected EntryCommands.MailAdmission adapter.
type MobileAccess struct {
	Provider MobileProvider
	Project  MobileProjection
}

func (m MobileAccess) Run(ctx context.Context, db *sql.DB, operation string) error {
	return m.run(ctx, db, operation, false)
}

// Reconcile only looks up and delivers an already committed operation.
func (m MobileAccess) Reconcile(ctx context.Context, db *sql.DB, operation string) error {
	return m.run(ctx, db, operation, true)
}

func (m MobileAccess) run(ctx context.Context, db *sql.DB, operation string, read bool) error {
	if missingPINValue(ctx) || db == nil || missingPINValue(m.Provider) || (!read && m.Project == nil) || ctx.Err() != nil {
		return identity.Unavailable
	}
	if operation == "" {
		return identity.Denied
	}
	bind := m.Provider.Bind
	if read {
		bind = m.Provider.ReadBinding
	}
	b, err := bind(ctx, db, operation)
	if err = mobileError(ctx, err); err != nil {
		return err
	}
	if b.Input.Operation != operation {
		return identity.Stale
	}
	s := mobileSource{ctx: ctx, db: db, provider: m.Provider, project: m.Project, binding: b, readOnly: read}
	a := newMailAdmission(s, b.key())
	if read {
		return a.reconcile()
	}
	return a.admit()
}

func mobileError(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return identity.Unavailable
	}
	return mailAdmissionError(err)
}

type mobileSource struct {
	ctx      context.Context
	db       *sql.DB
	provider MobileProvider
	project  MobileProjection
	binding  MobileBinding
	readOnly bool
}

func (s mobileSource) check(b mailBinding) error {
	if s.ctx.Err() != nil {
		return identity.Unavailable
	}
	if b != s.binding.key() {
		return identity.Stale
	}
	return nil
}

func (s mobileSource) hold(b mailBinding) (mailDelivery, error) {
	if err := s.check(b); err != nil {
		return nil, err
	}
	d, key, err := s.provider.Hold(s.ctx, s.db, s.binding)
	var held mailDelivery
	if !missingPINValue(d) {
		held = mobileFence{mobileSource: s, delivery: d}
	}
	if err = mobileError(s.ctx, err); err == nil {
		err = s.check(key.key())
	}
	return held, err
}

type mobileFence struct {
	mobileSource
	delivery MobileDelivery
}

func (d mobileFence) fresh(b mailBinding) (mailLedger, mailBinding, identity.MailPIN, access.Verifier, error) {
	if err := d.check(b); err != nil {
		return nil, mailBinding{}, identity.MailPIN{}, nil, err
	}
	if d.readOnly {
		return nil, mailBinding{}, identity.MailPIN{}, nil, identity.Denied
	}
	tx, key, pin, proof, err := d.delivery.Fresh(d.ctx, d.db, d.binding)
	var ledger mailLedger
	if !missingPINValue(tx) {
		ledger = mobileTransaction{mobileSource: d.mobileSource, reader: tx, writer: tx}
	}
	if missingPINValue(proof) {
		proof = nil
	}
	return ledger, key.key(), pin, proof, mobileError(d.ctx, err)
}

func (d mobileFence) read(b mailBinding) (mailLedger, mailBinding, error) {
	if err := d.check(b); err != nil {
		return nil, mailBinding{}, err
	}
	if !d.readOnly {
		return nil, mailBinding{}, identity.Denied
	}
	tx, key, err := d.delivery.Read(d.ctx, d.db, d.binding)
	var ledger mailLedger
	if !missingPINValue(tx) {
		ledger = mobileTransaction{mobileSource: d.mobileSource, reader: tx}
	}
	return ledger, key.key(), mobileError(d.ctx, err)
}

func (d mobileFence) give(b mailBinding, r Result) error {
	if err := d.check(b); err != nil {
		return err
	}
	return mobileError(d.ctx, d.delivery.Give(d.ctx, d.binding, r))
}

func (d mobileFence) release() {
	d.delivery.Release()
}

type mobileTransaction struct {
	mobileSource
	reader MobileReadLedger
	writer MobileLedger
}

func (t mobileTransaction) live(b mailBinding) (Snapshot, time.Time, error) {
	if err := t.check(b); err != nil {
		return Snapshot{}, time.Time{}, err
	}
	s, at, err := t.reader.Live(t.ctx, t.binding)
	return s, at, mobileError(t.ctx, err)
}

func (t mobileTransaction) lookup(b mailBinding) (mailReceipt, bool, error) {
	if err := t.check(b); err != nil {
		return mailReceipt{}, false, err
	}
	c, found, err := t.reader.Lookup(t.ctx, t.binding)
	if err = mobileError(t.ctx, err); err != nil {
		return mailReceipt{}, false, err
	}
	if !found {
		if c != (MobileReceipt{}) {
			return mailReceipt{}, false, identity.Unavailable
		}
		return mailReceipt{}, false, nil
	}
	if c.Binding != t.binding {
		return mailReceipt{}, false, identity.Stale
	}
	return mailReceipt{key: c.Binding.key(), reply: copyMailResult(c.Reply)}, true, nil
}

func (t mobileTransaction) commit(b mailBinding, m Mutation) error {
	if err := t.check(b); err != nil {
		return err
	}
	if t.readOnly || missingPINValue(t.writer) || !b.valid() {
		return identity.Denied
	}
	if t.project == nil || missingPINValue(t.reader) {
		return identity.Unavailable
	}
	if !mailResult(m.Reply, b.input) {
		return identity.Stale
	}
	s, _, err := (&mailUnit{tx: t, key: b}).current()
	if err != nil {
		return err
	}
	if s.Registry.Machines == nil || m.Next.Registry.Machines == nil {
		return identity.Unavailable
	}
	tx, err := t.writer.ProjectionTx(t.ctx, t.binding)
	if err = mobileError(t.ctx, err); err != nil {
		return err
	}
	if tx == nil {
		return identity.Unavailable
	}
	current := s.Registry.Copy()
	next := m
	next.Next.Registry = m.Next.Registry.Copy()
	next.Reply = copyMailResult(m.Reply)
	next.Outbox = append([]devices.Event(nil), m.Outbox...)
	if err := t.check(b); err != nil {
		return err
	}
	if err := mobileError(t.ctx, t.project(t.ctx, tx, t.binding, current, next)); err != nil {
		return err
	}
	return mobileError(t.ctx, t.writer.Commit(t.ctx, t.binding, m))
}

func (t mobileTransaction) close() {
	t.reader.Close()
}
