package restart

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"reflect"
	"sync/atomic"
	"time"

	a "ultratel.local/chat/internal/access"
	c "ultratel.local/chat/internal/chatcore"
	ct "ultratel.local/chat/internal/contacts"
	d "ultratel.local/chat/internal/devices"
	g "ultratel.local/chat/internal/groups"
	p "ultratel.local/chat/internal/profile"
	"ultratel.local/chat/internal/quota"
	s "ultratel.local/chat/snapshot"
)

// Inventory comes from the complete locked membership and directory indices.
// The independent sequencer and backup ledger reserve their own fences.
// These fields cannot supply a registry, timestamp or authorization verdict.
type Inventory struct {
	Complete, FreshKeys                      bool
	Profile                                  p.Person
	Direct                                   []Prior
	Groups                                   []g.Group
	DirectCount, GroupCount                  int
	Last, Seq, Offset                        uint64
	FreshID, FreshQR, FreshSession, Official string
	Until                                    time.Time
}

// CutoverServices owns independent protected data: the directory, complete
// room graph, credential issuer, handle issuer and backup ledger. All methods
// stage in this transaction and fail on incomplete coverage. No network I/O,
// nested commit, deferred authorization checks or callback retention.
type CutoverServices struct {
	Inventory    func(context.Context, *sql.Tx, RecoveryPin, a.Scope) (Inventory, error)
	PrepareKeys  func(context.Context, *sql.Tx, RecoveryPin, Rotation) error
	StageTomb    func(context.Context, *sql.Tx, s.Tomb) error
	WriteProfile func(context.Context, *sql.Tx, p.Person, p.Person, ct.Consent) error
	WriteRoom    func(context.Context, *sql.Tx, Prior, Route) error
	WriteGroup   func(context.Context, *sql.Tx, g.Group, g.Result) error
	RetireDomain func(context.Context, *sql.Tx, Effect) error
	BindHandles  func(context.Context, *sql.Tx, RecoveryPin, d.Registry, d.Registry, d.Ticket, time.Time) error
	StopHandle   func(context.Context, *sql.Tx, RecoveryPin, d.Ticket) error
}

func (x CutoverServices) ready() bool {
	return x.Inventory != nil && x.PrepareKeys != nil && x.StageTomb != nil && x.WriteProfile != nil && x.WriteRoom != nil && x.WriteGroup != nil &&
		x.RetireDomain != nil && x.BindHandles != nil && x.StopHandle != nil
}

// SQLStore is a single-use direct Store for CommitRestart. Reconcile opens
// only a read-only transaction. Neither mode falls back to the other. The
// ordered host dispatch below additionally supports erase-epoch changes.
type SQLStore struct {
	Context   context.Context
	Authority SQLAuthority
	Services  CutoverServices
	Reconcile bool
	used      atomic.Bool
}

var _ Store = (*SQLStore)(nil)

type sqlRestartTx struct {
	intent                                                                   intentProof
	originalDevices                                                          int64
	originalUntil                                                            sql.NullTime
	terminal                                                                 terminalProof
	phoneIndex                                                               string
	ctx                                                                      context.Context
	tx                                                                       *sql.Tx
	auth                                                                     SQLAuthority
	services                                                                 CutoverServices
	readOnly, authorized, verified, looked, eligible, prepared, fenced, done bool
	order                                                                    *OrderEvidence
	version                                                                  uint64
	stop                                                                     *stopFence
	inventory                                                                Inventory
	plan                                                                     *Plan
	policy, accountVersion, accountEpoch                                     uint64
}

var _ Tx = (*sqlRestartTx)(nil)
var _ a.Journal = (*sqlRestartTx)(nil)

func (t *sqlRestartTx) valid(req a.Request) bool {
	return t != nil && t.tx != nil && req == t.auth.Pin.Original && t.auth.live(t.ctx, t.auth.Pin)
}
func (t *sqlRestartTx) authorize(permit string) error {
	if t == nil || t.tx == nil || t.readOnly || t.authorized || !t.services.ready() {
		return c.Denied
	}
	if err := t.pinIntent(permit); err != nil {
		return err
	}
	if err := t.auth.dispatchHead(t.ctx, t.tx, t.auth.Pin, "consumed", permit); err != nil {
		return err
	}
	t.authorized = true
	return nil
}
func (t *sqlRestartTx) VerifyOrigin(req a.Request) error {
	if !t.valid(req) || !t.authorized || t.verified {
		return c.Denied
	}
	phase, err := t.auth.origin(t.ctx, t.tx, t.auth.Pin, !t.readOnly)
	if err != nil || !t.readOnly && phase != "consumed" {
		return c.Denied
	}
	t.verified = true
	return nil
}
func (t *sqlRestartTx) record(req a.Request) (RecoveryRecord, error) {
	if !t.valid(req) || !t.verified || t.looked {
		return RecoveryRecord{}, c.Denied
	}
	r, err := t.auth.lookup(t.ctx, t.tx, t.auth.Pin)
	if err != nil {
		return RecoveryRecord{}, err
	}
	t.looked = true
	t.done = r.Record.State != "absent"
	return r.Record, nil
}
func (t *sqlRestartTx) Lookup(req a.Request) (a.Receipt, bool, error) {
	r, err := t.record(req)
	if err != nil {
		return a.Receipt{}, false, err
	}
	if r.State == "stopped" {
		return a.Receipt{}, false, c.Denied
	}
	return r.Receipt, r.State == "committed", nil
}

func (t *sqlRestartTx) observe(req a.Request) (OrderEvidence, error) {
	var zero OrderEvidence
	if !t.valid(req) || !t.looked || t.done || t.order != nil || t.readOnly {
		return zero, c.Denied
	}
	// Serialize admission and retirement with D1 status, generation and policy.
	if t.tx.QueryRowContext(t.ctx, `SELECT revision FROM d1.control WHERE singleton AND environment=$1 FOR UPDATE`,
		t.auth.Environment).Scan(&t.policy) != nil || t.policy == 0 || t.policy >= 9007199254740991 {
		return zero, c.Unavailable
	}
	if t.tx.QueryRowContext(t.ctx, `SELECT version,epoch,phone_index,devices FROM d1.accounts WHERE id=$1 AND generation=$2 AND status='active' AND xmin<>pg_current_xact_id()::xid FOR UPDATE`,
		req.Scope.Account, req.Scope.Generation).Scan(&t.accountVersion, &t.accountEpoch, &t.phoneIndex, &t.originalDevices) != nil || t.originalDevices < 0 || t.phoneIndex == "" || t.accountVersion == 0 || t.accountEpoch == 0 {
		return zero, c.Denied
	}
	// Capture even an expired historical lifetime before opening the
	// ordered registry. An absent SQL actor is legal only for a pending
	// observation. Never adopt a row first created by the ordering callback.
	const freeze = `SELECT valid_until,xmin<>pg_current_xact_id()::xid AND isfinite(valid_until)
 FROM authority.device WHERE environment=$1 AND account_id=$2 AND generation=$3 AND device_id=$4 FOR UPDATE`
	var untouched bool
	observed := t.tx.QueryRowContext(t.ctx, freeze, t.auth.Environment, req.Scope.Account, req.Scope.Generation, req.Scope.Device).Scan(&t.originalUntil, &untouched)
	if observed != sql.ErrNoRows && (observed != nil || !untouched || !t.originalUntil.Valid || t.originalUntil.Time.IsZero()) {
		return zero, c.Stale
	}
	ev, version, err := t.auth.evidence(t.ctx, t.tx, t.auth.Pin, false)
	if err != nil {
		return zero, err
	}
	// A pending observation has no device row. A historical revocation
	// always does, even if its protected session has already been erased.
	// Preserve absence as carefully as a positive lifetime: Order must not
	// delete the actor and then rely on a successful NOT EXISTS.
	machine, known := ev.State.Registry.Machines[req.Scope.Device]
	if !known || ev.Current.Device != req.Scope.Device ||
		t.originalUntil.Valid != (machine.Session != "" || machine.Revoked) {
		return zero, c.Stale
	}
	life := actorLifetime{}
	if t.originalUntil.Valid {
		life.until = t.originalUntil.Time
	}
	if err := t.actorRow(ev.Current, machine, life); err != nil {
		return zero, err
	}
	t.order = &ev
	t.version = version
	if ev.Remote == "unordered" {
		// Do not expose the ordered registry map or run another supervisor
		// callback before freezing this actor and its exact lifetime.
		f, err := t.captureStop()
		if err != nil {
			return zero, err
		}
		t.stop = &f
	}
	return ev, nil
}
func (t *sqlRestartTx) CheckOrder(req a.Request) (a.Order, error) {
	ev, err := t.observe(req)
	if err != nil {
		return a.Unknown, err
	}
	x, err := ev.snapshot(req)
	if err != nil {
		return a.Unknown, err
	}
	if x.remote == afterRemote || x.erase == afterEraseChange && x.remote != remoteUnordered {
		return a.ProvenLate, nil
	}
	// CommitRestart cannot execute a different epoch or a terminal stop.
	// The ordered dispatch contract handles those paths without rewriting req.
	if ev.Current != req.Scope || receiverClassify(req, x) != receiverEligible {
		return a.Unknown, nil
	}
	t.eligible = true
	return a.ProvenEligible, nil
}
func (t *sqlRestartTx) LockAll(req a.Request) (Locked, error) {
	if !t.valid(req) || !t.eligible || t.order == nil || t.plan != nil || t.readOnly || t.done {
		return Locked{}, c.Denied
	}
	scope := t.order.Current
	x, err := t.services.Inventory(t.ctx, t.tx, t.auth.Pin, scope)
	if err != nil || !t.valid(req) || !authorityRef.MatchString(x.FreshID) || !authorityRef.MatchString(x.Official) ||
		x.FreshSession == "" || x.FreshQR == "" || x.Seq > 9007199254740991 || x.DirectCount != len(x.Direct) || x.GroupCount != len(x.Groups) {
		return Locked{}, c.Unavailable
	}
	var now time.Time
	if t.tx.QueryRowContext(t.ctx, `SELECT clock_timestamp()`).Scan(&now) != nil || !now.Before(x.Until) || now.IsZero() {
		return Locked{}, c.Denied
	}
	state := Locked{precedesRemote: t.order.Remote == "before", prior: t.order.State.prior, Registry: t.order.State.Registry.Copy(), Profile: x.Profile, Direct: x.Direct, Groups: x.Groups, DirectCount: x.DirectCount, GroupCount: x.GroupCount,
		Complete: x.Complete, At: now.UTC(), Last: x.Last, Seq: x.Seq, Offset: x.Offset, FreshID: x.FreshID, FreshQR: x.FreshQR, FreshSession: x.FreshSession, FreshKeys: x.FreshKeys}
	// Inventory reserves protected fresh keys. PrepareKeys must independently
	// consume that reservation for the exact plan before any write can commit.
	execution := req
	execution.Scope = scope
	plan, err := Cutover(execution, state)
	if err != nil {
		return Locked{}, err
	}
	plan.Receipt.Original = req
	plan.Rotation.Request = req
	t.plan = &plan
	t.inventory = x
	return state, nil
}
func (t *sqlRestartTx) Prepare(rotation Rotation) error {
	if !t.valid(rotation.Request) || t.plan == nil || t.prepared || t.done || t.readOnly || t.plan.Rotation != rotation {
		return c.Denied
	}
	if t.services.PrepareKeys(t.ctx, t.tx, t.auth.Pin, rotation) != nil || !t.valid(rotation.Request) {
		return c.Unavailable
	}
	t.prepared = true
	return nil
}
func (t *sqlRestartTx) Fence(tomb s.Tomb) error {
	if t == nil || !t.prepared || t.fenced || t.done || t.plan == nil || t.plan.Ledger != tomb || !t.valid(t.plan.Receipt.Original) {
		return c.Denied
	}
	if t.services.StageTomb(t.ctx, t.tx, tomb) != nil {
		return c.Unavailable
	}
	if err := one(t.ctx, t.tx, `INSERT INTO authority.restart_fence(environment,claim_id,account_id,generation,ledger_offset,cutover)
 VALUES($1,$2,$3,$4,$5,$6)`, t.auth.Environment, t.auth.ClaimID, tomb.Account, tomb.Generation, tomb.Offset, tomb.Through); err != nil {
		return err
	}
	t.fenced = true
	return nil
}
func (t *sqlRestartTx) Apply(plan Plan) error {
	if !t.valid(plan.Receipt.Original) || !t.fenced || t.done || t.readOnly || t.plan == nil || !reflect.DeepEqual(*t.plan, plan) {
		return c.Denied
	}
	if err := t.apply(plan); err != nil {
		return err
	}
	t.done = true
	return nil
}

func (s *SQLStore) Once(req a.Request, fn func(Tx) error) error {
	if s == nil || !s.used.CompareAndSwap(false, true) || fn == nil || req != s.Authority.Pin.Original {
		return c.Denied
	}
	ctx, auth := s.Context, s.Authority
	if !auth.live(ctx, auth.Pin) {
		return c.Denied
	}
	db := auth.Primary
	var permit string
	if s.Reconcile {
		db = auth.ReadOnly
		if db == nil || db == auth.Primary {
			return c.Unavailable
		}
	} else {
		if !s.Services.ready() || db == nil {
			return c.Unavailable
		}
		var err error
		permit, err = auth.consume(ctx, auth.Pin)
		if err != nil {
			return err
		}
	}
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable, ReadOnly: s.Reconcile})
	if err != nil {
		return c.Unavailable
	}
	defer tx.Rollback()
	turn := &sqlRestartTx{ctx: ctx, tx: tx, auth: auth, services: s.Services, readOnly: s.Reconcile, authorized: s.Reconcile}
	defer func() { turn.tx = nil }()
	if !s.Reconcile {
		if err := turn.authorize(permit); err != nil {
			return err
		}
	}
	if err := fn(turn); err != nil {
		return err
	}
	if !turn.done || !turn.verified || !turn.looked || !turn.valid(req) {
		return c.Unavailable
	}
	// The host's DispatchSQL path already gets this from bindRestartQuota.
	if !s.Reconcile && turn.plan != nil {
		book := quota.Ledger{Ctx: ctx, Tx: tx, Environment: auth.Environment}
		if err := book.Create(turn.plan.Profile.Key); err != nil {
			return err
		}
	}
	if !turn.valid(req) || turn.BeforeCommit(tx, auth.Pin) != nil || tx.Commit() != nil || !auth.live(ctx, auth.Pin) {
		return c.Unavailable
	}
	return nil
}

type sqlDispatchRows struct {
	*sqlRestartTx
	once   atomic.Bool
	digest [sha256.Size]byte
}

var _ DispatchRows = (*sqlDispatchRows)(nil)

func (r *sqlDispatchRows) Authorize(permit string) error {
	if r == nil || !r.once.CompareAndSwap(false, true) {
		return c.Denied
	}
	got := sha256.Sum256([]byte(permit))
	if subtle.ConstantTimeCompare(got[:], r.digest[:]) != 1 {
		return c.Denied
	}
	return r.authorize(permit)
}
func (r *sqlDispatchRows) Lookup(req a.Request) (RecoveryRecord, error) { return r.record(req) }
func (r *sqlDispatchRows) Lock(req a.Request) (OrderEvidence, error) {
	ev, err := r.observe(req)
	if err != nil {
		return OrderEvidence{}, err
	}
	x, err := ev.snapshot(req)
	if err != nil {
		return OrderEvidence{}, err
	}
	switch receiverClassify(req, x) {
	case receiverLockUnknown:
		return ev, nil
	case receiverEligible:
		r.eligible = true
		ev.State, err = r.LockAll(req)
		return ev, err
	}
	return OrderEvidence{}, c.Denied
}

func (s SQLAuthority) Dispatch(services CutoverServices) (DispatchSQL, error) {
	if s.Primary == nil || s.Primary == s.ReadOnly || s.ReadOnly == nil || !services.ready() || s.Verify == nil || s.Order == nil || s.Seal == nil || s.Open == nil {
		return DispatchSQL{}, c.Unavailable
	}
	// Bind the durable burn to this particular provider object as well.
	// Another instance cannot accept a permit issued before a lost reply.
	var consumed atomic.Bool
	var handoff atomic.Pointer[[sha256.Size]byte]
	consume := func(ctx context.Context, p RecoveryPin) (string, error) {
		if !consumed.CompareAndSwap(false, true) {
			return "", c.Denied
		}
		permit, err := s.consume(ctx, p)
		if err != nil {
			return "", err
		}
		digest := sha256.Sum256([]byte(permit))
		handoff.Store(&digest)
		return permit, nil
	}
	return DispatchSQL{Pin: s.Pin, DB: s.Primary, Current: s.live, Consume: consume,
		Open: func(ctx context.Context, tx *sql.Tx, p RecoveryPin) (DispatchRows, error) {
			digest := handoff.Swap(nil)
			if digest == nil || tx == nil || !s.live(ctx, p) {
				return nil, c.Denied
			}
			return &sqlDispatchRows{sqlRestartTx: &sqlRestartTx{ctx: ctx, tx: tx, auth: s, services: services}, digest: *digest}, nil
		}}, nil
}
