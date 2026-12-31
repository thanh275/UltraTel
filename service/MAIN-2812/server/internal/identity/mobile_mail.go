package identity

import (
	"context"
	"database/sql"
	"time"
)

// MobileMail is assembled only by the protected server. Its source and all
// records below are internal database contracts, never client payloads.
// Flow is copied by value and remains opaque outside identity. The provider
// must preserve exact values, including canonical time representations.
type MobileMail struct {
	Source MobileMailSource
}

// MobileMailKey identifies the original authenticated command. Action is
// exactly sendOTP or checkOTP. Lifetime identifies a connection, not a TTL.
type MobileMailKey struct {
	Action, Operation      string
	Request                Request
	Owner                  Owner
	ChallengeID            string
	Installation, Lifetime string
}

// MobileMailState is a fresh authoritative snapshot under the relevant locks.
type MobileMailState struct {
	At                     time.Time
	Owner                  Owner
	Device                 string
	Platform               Platform
	Installation, Lifetime string
	Eligible, Exists       bool
	Flow                   Flow
}

// MobileMailPINRecord preserves the original successful verification. Never
// reconstruct its key, flow or policy deadline from a later read or OTP TTL.
type MobileMailPINRecord struct {
	Key               MobileMailKey
	Flow              Flow
	VerifiedAt, Until time.Time
}

// MobileMailFact is an immutable ledger value, including spent denials.
type MobileMailFact struct {
	Key      MobileMailKey
	Next     Flow
	Dispatch Dispatch
	Denied   bool
	PIN      MobileMailPINRecord
}

// MobileMailRead separates the durable fact from the current locked state.
type MobileMailRead struct {
	Fact      MobileMailFact
	Committed bool
	Current   MobileMailState
}

// MobileMailLoad exists only during the write transaction. Budget and Proof
// are transaction-bound capabilities, never ledger fields or credentials.
type MobileMailLoad struct {
	State    MobileMailState
	Limits   Limits
	Budget   Budget
	Proof    OTPAuthority
	PINUntil time.Time
}

// MobileMailSource is one trusted authority for the supplied DB and binding.
// Resolve reads the immutable command by global operation ID and authenticates
// the originating IP/AN connection, owner, installation and lifetime. The flow
// must already have been created by CommitFlow. Never accept client verdicts.
//
// Hold reauthenticates that same source and fences delivery against synchronous
// cancellation, revocation and lifetime changes. Its release is called once,
// including when returned with an error. All inner locks must permit this fence.
// ReadCommitted independently reads the authoritative primary by global
// operation, never staged data or a lagging replica. Under compatible locks it
// checks authorization, original flow binding, owner, device, lifetime, rights
// and canonical time together with the receipt. Finish the read before return.
// Only a zero record, false and nil establish definite absence.
//
// Give synchronously rechecks rights, binding, lifetime, cancellation and
// deadlines at handoff under the fence. Enforce single acceptance per full key
// across turns, including reconciliation. Never retain, queue or redirect the
// PIN, reenter the guard, or grant authentication. The PIN stage must perform
// its own locked checks. No method may retain a transaction or its capabilities.
type MobileMailSource interface {
	Resolve(context.Context, *sql.DB, string) (MobileMailKey, error)
	Hold(context.Context, *sql.DB, MobileMailKey) (func(), error)
	Lock(context.Context, *sql.Tx, MobileMailKey) (MobileMailRows, error)
	ReadCommitted(context.Context, *sql.DB, MobileMailKey) (MobileMailRead, bool, error)
	Give(context.Context, *sql.DB, MobileMailKey, MailPIN) error
}

// MobileMailRows is scoped to the supplied serializable transaction. Lock
// acquires the global operation lock even for absence, plus FlowID, owner,
// device, installation, lifetime and eligibility locks before returning.
// Lookup searches by operation alone. Only zero, false, nil means absent.
// Load pins original versions and canonical time, checks the existing flow's
// immutable binding and rejects closed or reused identities. Reserve locks
// cross-flow destination/device budgets and reserves a unique challenge and
// dispatch. VerifyOnce locks and consumes independent proof for this exact
// binding, operation and lifetime. Both stage only in this transaction.
//
// StageCAS compares the original locked versions and state, inserts the fact
// without overwrite and updates the flow atomically with all reservations,
// proof consumption and spent attempts, including denied checks. Never reuse
// challenges or replace the challenge being verified. Recheck must enforce
// the original locks, versions, binding, rights, uniqueness and all applicable
// deadlines through actual commit using database-side commit constraints or
// equivalent guarantees. Return fresh canonical time. A precommit clock read
// alone is insufficient. Fail closed if these guarantees are unavailable.
// Never commit, roll back, retry, send externally or retain transaction data.
type MobileMailRows interface {
	Lookup(context.Context, string) (MobileMailFact, bool, error)
	Load(context.Context, MobileMailKey) (MobileMailLoad, error)
	StageCAS(context.Context, MobileMailKey, MobileMailState, MobileMailFact) error
	Recheck(context.Context, MobileMailKey, MobileMailState, MobileMailFact) (time.Time, error)
}

func (k MobileMailKey) internal() mailTxKey {
	var action mailAction
	switch k.Action {
	case "sendOTP":
		action = mailResend
	case "checkOTP":
		action = mailVerify
	}
	return mailTxKey{
		q: mailRequest{action: action, operation: k.Operation, request: k.Request,
			owner: k.Owner, challengeID: k.ChallengeID},
		installation: k.Installation, lifetime: k.Lifetime,
	}
}

func (s MobileMailState) internal() mailTxState {
	return mailTxState{at: s.At, owner: s.Owner, device: s.Device,
		platform: s.Platform, installation: s.Installation, lifetime: s.Lifetime,
		eligible: s.Eligible, exists: s.Exists, flow: s.Flow}
}

func (f MobileMailFact) internal() (mailTxFact, error) {
	if f == (MobileMailFact{}) {
		return mailTxFact{}, nil
	}
	k := f.Key.internal()
	if !k.valid() {
		return mailTxFact{}, Stale
	}
	c := mailTxFact{key: k, next: f.Next, dispatch: f.Dispatch, denied: f.Denied}
	if f.PIN != (MobileMailPINRecord{}) {
		p := f.PIN
		if p.Key != f.Key || k.q.action != mailVerify || f.Denied {
			return mailTxFact{}, Stale
		}
		c.pin = mailPINRecord{key: p.Key.internal().q, flow: p.Flow,
			installation: p.Key.Installation, lifetime: p.Key.Lifetime,
			verifiedAt: p.VerifiedAt, until: p.Until}
	}
	if err := k.checkFact(c); err != nil {
		return mailTxFact{}, err
	}
	return c, nil
}

type mobileMailPorts struct {
	ctx    context.Context
	db     *sql.DB
	source MobileMailSource
	key    MobileMailKey
}

func (p mobileMailPorts) check(k mailTxKey) error {
	if p.ctx.Err() != nil {
		return Unavailable
	}
	if k != p.key.internal() || !k.valid() {
		return Denied
	}
	return nil
}

func (p mobileMailPorts) hold(k mailTxKey) (func(), error) {
	if err := p.check(k); err != nil {
		return nil, err
	}
	release, err := p.source.Hold(p.ctx, p.db, p.key)
	if err == nil && (release == nil || p.ctx.Err() != nil) {
		err = Unavailable
	}
	if err != nil {
		if release != nil {
			release()
		}
		return nil, mailTxError(err)
	}
	return release, nil
}

func (p mobileMailPorts) readCommitted(k mailTxKey) (mailTxRead, bool, error) {
	if err := p.check(k); err != nil {
		return mailTxRead{}, false, err
	}
	r, found, err := p.source.ReadCommitted(p.ctx, p.db, p.key)
	if err != nil {
		return mailTxRead{}, false, mailTxError(err)
	}
	if p.ctx.Err() != nil || (!found && r != (MobileMailRead{})) {
		return mailTxRead{}, false, Unavailable
	}
	if !found {
		return mailTxRead{}, false, nil
	}
	if r.Fact.Key != p.key {
		return mailTxRead{}, false, Stale
	}
	c, err := r.Fact.internal()
	if err != nil {
		return mailTxRead{}, false, err
	}
	return mailTxRead{fact: c, committed: r.Committed, current: r.Current.internal()}, true, nil
}

type mobileMailWrite struct {
	ctx      context.Context
	key      MobileMailKey
	rows     MobileMailRows
	original MobileMailState
	staged   MobileMailFact
}

func (w *mobileMailWrite) lookup() (mailTxFact, bool, error) {
	if w.ctx.Err() != nil {
		return mailTxFact{}, false, Unavailable
	}
	f, found, err := w.rows.Lookup(w.ctx, w.key.Operation)
	if err != nil {
		return mailTxFact{}, false, mailTxError(err)
	}
	if w.ctx.Err() != nil || (!found && f != (MobileMailFact{})) {
		return mailTxFact{}, false, Unavailable
	}
	if found && f.Key != w.key {
		return mailTxFact{}, false, Stale
	}
	c, err := f.internal()
	return c, found, err
}

func (w *mobileMailWrite) load() (mailTxLoad, error) {
	if w.ctx.Err() != nil {
		return mailTxLoad{}, Unavailable
	}
	l, err := w.rows.Load(w.ctx, w.key)
	if err != nil {
		return mailTxLoad{}, mailTxError(err)
	}
	if w.ctx.Err() != nil {
		return mailTxLoad{}, Unavailable
	}
	k := w.key.internal()
	if err := k.live(l.State.internal()); err != nil {
		return mailTxLoad{}, err
	}
	if !l.State.Exists || l.State.Flow.req != w.key.Request || l.State.Flow.owner != w.key.Owner {
		return mailTxLoad{}, Stale
	}
	if (k.q.action == mailResend && enrollmentOTPNil(l.Budget)) ||
		(k.q.action == mailVerify && enrollmentOTPNil(l.Proof)) {
		return mailTxLoad{}, Unavailable
	}
	w.original = l.State
	return mailTxLoad{state: l.State.internal(), limits: l.Limits,
		budget: l.Budget, proof: l.Proof, pinUntil: l.PINUntil}, nil
}

func (w *mobileMailWrite) stage(c mailTxFact) error {
	if w.ctx.Err() != nil || !w.original.Exists || w.staged != (MobileMailFact{}) {
		return Unavailable
	}
	k := w.key.internal()
	if err := k.checkFact(c); err != nil {
		return err
	}
	f := MobileMailFact{Key: w.key, Next: c.next, Dispatch: c.dispatch, Denied: c.denied}
	if c.pin != (mailPINRecord{}) {
		f.PIN = MobileMailPINRecord{Key: w.key, Flow: c.pin.flow,
			VerifiedAt: c.pin.verifiedAt, Until: c.pin.until}
	}
	if err := w.rows.StageCAS(w.ctx, w.key, w.original, f); err != nil {
		return mailTxError(err)
	}
	w.staged = f
	return nil
}

func (w *mobileMailWrite) recheck() error {
	if w.ctx.Err() != nil {
		return Unavailable
	}
	if w.staged == (MobileMailFact{}) {
		return nil
	}
	at, err := w.rows.Recheck(w.ctx, w.key, w.original, w.staged)
	if err != nil {
		return mailTxError(err)
	}
	if at.IsZero() || at.Before(w.original.At) || w.ctx.Err() != nil {
		return Unavailable
	}
	s := w.original.internal()
	s.at = at
	k := w.key.internal()
	if err := k.live(s); err != nil {
		return err
	}
	if k.q.action == mailVerify {
		if !at.Before(s.flow.otp.expires) || (!w.staged.Denied && !at.Before(w.staged.PIN.Until)) {
			return Expired
		}
	} else if !at.Before(w.staged.Dispatch.Expires) {
		return Expired
	}
	return nil
}

func (p mobileMailPorts) transact(k mailTxKey, apply func(mailTxWrite) error) error {
	if err := p.check(k); err != nil {
		return err
	}
	if apply == nil {
		return Unavailable
	}
	tx, err := p.db.BeginTx(p.ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return Unavailable
	}
	defer tx.Rollback()
	rows, err := p.source.Lock(p.ctx, tx, p.key)
	if err != nil {
		return mailTxError(err)
	}
	if enrollmentOTPNil(rows) || p.ctx.Err() != nil {
		return Unavailable
	}
	w := &mobileMailWrite{ctx: p.ctx, key: p.key, rows: rows}
	if err := apply(w); err != nil {
		return mailTxError(err)
	}
	if err := w.recheck(); err != nil {
		return err
	}
	if p.ctx.Err() != nil || tx.Commit() != nil {
		return Unavailable
	}
	return nil
}

// Run implements EntryCommands.LoginMailOTP. An uncertain result is never
// retried or reconciled automatically.
func (m MobileMail) Run(ctx context.Context, db *sql.DB, opID string) error {
	return m.run(ctx, db, opID, false)
}

// Reconcile is an explicit read-only delivery turn for an uncertain checkOTP.
func (m MobileMail) Reconcile(ctx context.Context, db *sql.DB, opID string) error {
	return m.run(ctx, db, opID, true)
}

func (m MobileMail) run(ctx context.Context, db *sql.DB, opID string, reconcile bool) error {
	if enrollmentOTPNil(ctx) || db == nil || enrollmentOTPNil(m.Source) || ctx.Err() != nil {
		return Unavailable
	}
	if opID == "" {
		return Denied
	}
	key, err := m.Source.Resolve(ctx, db, opID)
	if err != nil {
		return mailTxError(err)
	}
	if ctx.Err() != nil {
		return Unavailable
	}
	k := key.internal()
	if key.Operation != opID || !k.valid() {
		return Denied
	}
	adapter := mobileMailPorts{ctx: ctx, db: db, source: m.Source, key: key}
	p := mailTxPorts{guard: adapter, reader: adapter}
	if !reconcile {
		p.writer = adapter
	}
	if k.q.action == mailResend {
		if reconcile {
			return Denied
		}
		_, err = p.resend(k)
	} else {
		turn, turnErr := newMailDeliveryTurn(k, p, func(pin MailPIN) error {
			if ctx.Err() != nil {
				return Unavailable
			}
			return mailTxError(m.Source.Give(ctx, db, key, pin))
		})
		if turnErr != nil {
			return mailTxError(turnErr)
		}
		if reconcile {
			err = turn.reconcile()
		} else {
			err = turn.fresh()
		}
	}
	if ctx.Err() != nil {
		return Unavailable
	}
	return mailTxError(err)
}
