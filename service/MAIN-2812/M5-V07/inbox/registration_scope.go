package inbox

import (
	"context"
	"database/sql"
	"sync"
	"sync/atomic"
	"time"

	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/control"
	"ultratel.local/chat/internal/devices"
	"ultratel.local/chat/internal/identity"
	"ultratel.local/chat/internal/m3flow"
	r "ultratel.local/chat/m5runtime"
)

// The owner index is the independently provisioned A1 identity of the pool,
// never an administrative credential. Only primary opens registration SQL.
type RegistrationLedger struct {
	primary, ownerIndex, policy *sql.DB
	catalog                     *r.CatalogTrust
	rooms                       m3flow.RoomRows
	mu                          sync.Mutex
	byFlow                      map[string]*registrationTurn
}

func NewRegistrationLedger(primary, ownerIndex, policy *sql.DB, catalog *r.CatalogTrust, rooms m3flow.RoomRows) (*RegistrationLedger, EnrollmentWriter, error) {
	var none EnrollmentWriter
	if primary == nil || policy == nil || ownerIndex == nil || primary == policy || primary == ownerIndex || policy == ownerIndex ||
		catalog == nil || !rooms.Configured() || rooms.DB != primary || rooms.Environment != "staging" {
		return nil, none, c.Denied
	}
	svc, err := r.RegistrationService(primary, catalog)
	if err != nil || svc.DB != primary || svc.Environment != rooms.Environment || missingReceiver(svc.Trust) {
		return nil, none, c.Unavailable
	}
	l := &RegistrationLedger{primary: primary, ownerIndex: ownerIndex, policy: policy, catalog: catalog, rooms: rooms, byFlow: make(map[string]*registrationTurn)}
	return l, EnrollmentWriter{Primary: primary, Environment: svc.Environment, Trust: svc.Trust, Store: l, Authority: l}, nil
}

// The binding authenticates the complete signed entry decision including
// profile tags, envelopes, subject, session and installation. No bearer is
// included in this read-only description.
type RegistrationBinding struct {
	Witness                   identity.EntryWitness
	Request                   identity.Request
	Owner                     identity.Owner
	OwnerEpoch, FlowVersion   uint64
	PhoneIndex, RegisterID    string
	SessionDigest, InfoDigest [32]byte
}

type RegistrationIdentity struct {
	DisplayName, Username, Phone, PairRef string
	SessionUntil                          time.Time
}

func (RegistrationIdentity) MarshalJSON() ([]byte, error) { return nil, c.Denied }

// One operation from the independent protected local issuer. Resolve holds
// the exact name reservation and verified phone mapping. Confirm checks both
// confirmed PIN roles against PairRef and the signed envelopes. Activate
// installs only their handles and the first session at the agreed deadline.
// The issuer fences its authorization through commit and handoff. No callback
// commits, logs secrets, retains SQL handles or opens nested transactions.
type RegistrationIssue struct {
	Binding  RegistrationBinding
	Flows    identity.FlowVault
	Registry devices.RegistryVault
	Info     devices.Info
	Session  string
	Current  func() bool
	Lock     func(context.Context, *sql.Tx) error
	Resolve  func(context.Context, *sql.Tx, string) (RegistrationIdentity, error)
	Confirm  func(context.Context, *sql.Tx, identity.Request, identity.Registration, string, string) error
	Activate func(context.Context, *sql.Tx, identity.Owner, string, time.Time) error
}

func (RegistrationIssue) MarshalJSON() ([]byte, error) { return nil, c.Denied }

func (b RegistrationBinding) key() ClaimKey {
	return ClaimKey{b.Witness.Environment, b.Request.FlowID, b.Witness.Operation}
}
func (b RegistrationBinding) valid() bool {
	w, q, o := b.Witness, b.Request, b.Owner
	return w.RegistrationExecution() && w.Device == q.Device && q.Platform.Mobile() &&
		token.MatchString(q.FlowID) && token.MatchString(q.PhoneRef) && !q.Until.IsZero() &&
		q.Until == q.Until.UTC().Truncate(time.Microsecond) && q.Until.Year() <= 9999 &&
		(q.Purpose == identity.Signup && o == (identity.Owner{}) && b.OwnerEpoch == 0 ||
			q.Purpose == identity.Replace && token.MatchString(o.ID) && token.MatchString(o.MailRef) &&
				o.Generation > 0 && o.PinEpoch > 0 && o.Revision > 0 && b.OwnerEpoch > 0 && q.PhoneRef == o.PhoneRef) &&
		b.FlowVersion > 0 && b.FlowVersion < 9007199254740991 && token.MatchString(b.RegisterID) && b.RegisterID != o.ID &&
		registrationPhoneIndex(b.PhoneIndex) && b.SessionDigest != [32]byte{} && b.InfoDigest != [32]byte{}
}

func (b RegistrationBinding) deadline() time.Time {
	if b.Request.Until.Before(b.Witness.ValidUntil) {
		return b.Request.Until
	}
	return b.Witness.ValidUntil
}

type registrationTurn struct {
	ledger                   *RegistrationLedger
	issue                    RegistrationIssue
	grant                    registrationGrant
	attempt                  registrationAttempt
	bound                    claimBinding
	state                    atomic.Uint32
	closed                   atomic.Bool
	before                   control.Snapshot
	who                      RegistrationIdentity
	mail                     string
	started                  time.Time
	firstDB, lastDB, sampled time.Time
	sessionUntil             time.Time
	receiptFloor             time.Time
}

func (t *registrationTurn) deadline() time.Time {
	until := t.issue.Binding.deadline()
	if !t.sessionUntil.IsZero() && t.sessionUntil.Before(until) {
		return t.sessionUntil
	}
	return until
}

func (t *registrationTurn) live(ctx context.Context) bool {
	if t == nil || missingReceiver(ctx) || ctx.Err() != nil || t.closed.Load() || t.issue.Current == nil || !t.issue.Current() {
		return false
	}
	now, until := time.Now(), t.deadline()
	return !now.UTC().Before(t.started.UTC()) && now.Before(until) && t.started.UTC().Add(now.Sub(t.started)).Before(until) &&
		(t.firstDB.IsZero() || t.firstDB.Add(now.Sub(t.sampled)).Before(until)) && !t.closed.Load() && ctx.Err() == nil
}

// Calls on a turn are serialized by take. Include time spent acquiring
// locks and in provider callbacks even if either wall clock moves back.
func (t *registrationTurn) sample(ctx context.Context, tx *sql.Tx) bool {
	started := time.Now()
	var at time.Time
	const q = `SELECT clock_timestamp() WHERE current_setting('transaction_isolation')='serializable'
 AND current_setting('session_replication_role')='origin' AND NOT pg_is_in_recovery()`
	if tx == nil || !t.live(ctx) || tx.QueryRowContext(ctx, q).Scan(&at) != nil || at.IsZero() ||
		at.Before(t.lastDB) || !at.Before(t.deadline()) {
		return false
	}
	if t.firstDB.IsZero() {
		t.firstDB, t.sampled = at.UTC(), started
	}
	t.lastDB = at.UTC()
	return t.live(ctx)
}
func (t *registrationTurn) read(ctx context.Context, tx *sql.Tx, key ClaimKey) (registrationGrant, error) {
	if key != t.grant.key || !t.live(ctx) {
		return registrationGrant{}, c.Denied
	}
	if tx != nil {
		w := t.issue.Binding.Witness
		if t.firstDB.IsZero() && !t.sample(ctx, tx) {
			return registrationGrant{}, c.Denied
		}
		phase, err := w.Lock(ctx, tx)
		if err != nil || phase != identity.EntryExternal || !t.sample(ctx, tx) {
			return registrationGrant{}, c.Denied
		}
	}
	return t.grant, nil
}
func (t *registrationTurn) fence(ctx context.Context, tx *sql.Tx, g registrationGrant) error {
	if tx == nil || g != t.grant || !t.live(ctx) || t.issue.Lock == nil || t.issue.Lock(ctx, tx) != nil || !t.sample(ctx, tx) {
		return c.Denied
	}
	return nil
}

func (l *RegistrationLedger) turn(i RegistrationIssue) *registrationTurn {
	b := i.Binding
	return &registrationTurn{ledger: l, issue: i, started: time.Now(), grant: registrationGrant{key: b.key(), principal: b.Witness.AuthorizationID, role: "registration",
		binding: b.Witness.Binding, revision: b.Witness.PolicyRevision, primary: l.primary, owner: l.ownerIndex, policy: l.policy, catalog: l.catalog}}
}

// Arm reserves one slot for the original live EntryFence. It cannot claim
// before the separate entry nonce is committed. Failure and cancellation
// release the same slot even when admin.Register never calls Stage.
func (l *RegistrationLedger) Arm(ctx context.Context, i RegistrationIssue) (func(), error) {
	if l == nil || l.byFlow == nil || missingReceiver(ctx) || ctx.Err() != nil || !i.Binding.valid() ||
		i.Flows.Environment != "staging" || i.Registry.Environment != "staging" ||
		i.Flows.Seal == nil || i.Flows.Open == nil || i.Registry.Seal == nil || i.Registry.Open == nil ||
		i.Current == nil || i.Lock == nil || i.Resolve == nil || i.Confirm == nil || i.Activate == nil || i.Session == "" {
		return nil, c.Denied
	}
	t := l.turn(i)
	k := t.grant.key
	direct := registrationRooms{rooms: l.rooms, grant: t.grant, owner: c.Key{ID: i.Binding.Owner.ID, Generation: i.Binding.Owner.Generation}, live: t.live}
	source := registrationSource{read: t.read, fence: t.fence, claim: t.claim, pair: t.pair, stage: t.stage, receipt: t.receipt, direct: direct}
	g, err := source.authorize(ctx, k)
	if err != nil || g != t.grant {
		return nil, c.Denied
	}
	t.attempt = registrationAttempt{source: source, grant: g}
	t.bound = claimBinding{ctx: ctx, key: k, store: &t.attempt, pair: t.attempt.checkPair, receipt: t.attempt.checkReceipt}
	l.mu.Lock()
	if l.byFlow[k.Flow] != nil {
		l.mu.Unlock()
		return nil, c.Stale
	}
	l.byFlow[k.Flow] = t
	l.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			t.closed.Store(true)
			l.mu.Lock()
			if l.byFlow[k.Flow] == t {
				delete(l.byFlow, k.Flow)
			}
			l.mu.Unlock()
			// Do not let retained lease cleanup hold a failed SQL attempt alive.
			t = nil
		})
	}, nil
}

// A transition owns the two single-use adapters exclusively until it
// publishes the next state. No provider or SQL calls occur under the map lock.
func (l *RegistrationLedger) take(flow string, phase uint32) *registrationTurn {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	t := l.byFlow[flow]
	if t == nil || t.closed.Load() || !t.state.CompareAndSwap(phase, phase+1) {
		return nil
	}
	return t
}
func (l *RegistrationLedger) Claim(ctx context.Context, tx *sql.Tx, env, flow, op string) (control.Snapshot, control.Enroll, bool, error) {
	t := l.take(flow, 0)
	if t == nil || !t.live(ctx) {
		return control.Snapshot{}, control.Enroll{}, false, c.Denied
	}
	s, in, replay, err := t.bound.Claim(ctx, tx, env, flow, op)
	if err != nil || !t.live(ctx) {
		t.attempt.tx, t.bound.tx = nil, nil
		return control.Snapshot{}, control.Enroll{}, false, c.Denied
	}
	if replay {
		t.attempt.tx, t.bound.tx = nil, nil
	} else {
		t.state.Store(2)
	}
	return s, in, replay, nil
}
func (l *RegistrationLedger) ValidateRotation(identity.Grant, uint64) error { return identity.Denied }
func (l *RegistrationLedger) ValidatePair(q identity.Request, p identity.Registration, mail string) error {
	t := l.take(q.FlowID, 2)
	if t == nil || !t.live(t.bound.ctx) || t.bound.ValidatePair(q, p, mail) != nil || !t.live(t.bound.ctx) {
		return c.Denied
	}
	t.state.Store(4)
	return nil
}
func (l *RegistrationLedger) StageRegistration(ctx context.Context, tx *sql.Tx, env, flow, op string, p control.RegistrationPlan) (string, time.Time, error) {
	t := l.take(flow, 4)
	if t == nil || !t.live(ctx) {
		return "", time.Time{}, c.Denied
	}
	defer func() { t.attempt.tx = nil; t.bound.tx = nil }()
	room, until, err := t.bound.StageRegistration(ctx, tx, env, flow, op, p)
	if err != nil || !t.live(ctx) {
		return "", time.Time{}, c.Unavailable
	}
	return room, until, nil
}
