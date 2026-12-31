package identity

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"sync"
	"time"
	"unicode/utf8"
)

// SQLMobileMail is constructed by signed admission, never from a wire body.
// Grant.Revalidate must lock the exact installation, connection lifetime,
// mail destination and eligibility for Key. Fence serializes the handoff
// with cancellation and revocation independently of the SQL transaction.
type SQLMobileMail struct {
	Grant    EntryGrant
	Vault    FlowVault
	Key      MobileMailKey
	Limits   Limits
	PINUntil time.Time
	Fence    func(context.Context, MobileMailKey) (func(), error)
}

var _ MobileMailSource = SQLMobileMail{}

type mobileRows struct {
	tx                     *sql.Tx
	source                 SQLMobileMail
	turn                   challengeTurn
	state                  MobileMailState
	looked, absent, loaded bool
	staged                 MobileMailFact
	deadline               time.Time
}

type mobileRecord struct {
	Key                  MobileMailKey
	Next                 flowRecord
	Dispatch             Dispatch
	Denied               bool
	VerifiedAt, PINUntil time.Time
}

func (m SQLMobileMail) valid(k MobileMailKey) bool {
	g := m.Grant
	return k == m.Key && k.internal().valid() && utf8.ValidString(k.Lifetime) && m.Fence != nil &&
		g.Action == k.Action && g.Operation == k.Operation && g.Installation == k.Installation &&
		otpGrantMatches(g, m.Vault, k.Request, k.internal().q.binding()) &&
		(k.Action == "sendOTP" && m.PINUntil.IsZero() || k.Action == "checkOTP" && !m.PINUntil.IsZero() &&
			flowUTC(m.PINUntil) == m.PINUntil && !m.PINUntil.After(k.Request.Until))
}

// RequireMobileDeadline fails closed if the deployment has no active,
// deferred transaction-end guard. The table comes from a fixed allowlist.
func RequireMobileDeadline(ctx context.Context, tx *sql.Tx, table string) error {
	if table != "authority.mobile_mail" && table != "authority.mobile_handoff" && table != "authority.mobile_access" {
		return Denied
	}
	return requireCommitDeadline(ctx, tx, table)
}

// Only Resolve, ReadCommitted and Give own their transactions. Include any
// commit wait in the liveness check before handing data back to the caller.
func (m SQLMobileMail) finish(ctx context.Context, tx *sql.Tx, since, until time.Time) (time.Time, error) {
	g := m.Grant
	until = g.cutoff(nil, until)
	if m.Key.Request.Until.Before(until) {
		until = m.Key.Request.Until
	}
	end, err := g.authorized(ctx, tx, until)
	if err != nil {
		return time.Time{}, err
	}
	if end.db.Before(since) || !end.before(until) {
		return time.Time{}, Expired
	}
	if ctx.Err() != nil || tx.Commit() != nil || ctx.Err() != nil {
		return time.Time{}, Unavailable
	}
	if !end.before(until) {
		return time.Time{}, Expired
	}
	return end.db, nil
}

func (m SQLMobileMail) Resolve(ctx context.Context, db *sql.DB, operation string) (MobileMailKey, error) {
	if enrollmentOTPNil(ctx) || ctx.Err() != nil || db == nil || !m.valid(m.Key) || operation != m.Key.Operation {
		return MobileMailKey{}, Denied
	}
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return MobileMailKey{}, Unavailable
	}
	defer tx.Rollback()
	rows, err := m.lock(ctx, tx, m.Key)
	if err != nil {
		return MobileMailKey{}, err
	}
	if _, err = m.finish(ctx, tx, rows.state.At, m.Key.Request.Until); err != nil {
		return MobileMailKey{}, err
	}
	return m.Key, nil
}

func (m SQLMobileMail) Hold(ctx context.Context, db *sql.DB, k MobileMailKey) (func(), error) {
	if db == nil || enrollmentOTPNil(ctx) || ctx.Err() != nil || !m.valid(k) {
		return nil, Denied
	}
	release, err := m.Fence(ctx, k)
	if release != nil {
		release = sync.OnceFunc(release)
	}
	if err == nil && (release == nil || ctx.Err() != nil) {
		err = Unavailable
	}
	// mobileMailPorts owns exactly this release, including on failure.
	return release, err
}

func (m SQLMobileMail) Lock(ctx context.Context, tx *sql.Tx, k MobileMailKey) (MobileMailRows, error) {
	rows, err := m.lock(ctx, tx, k)
	if err != nil {
		return nil, err
	}
	return rows, nil
}

func (m SQLMobileMail) lock(ctx context.Context, tx *sql.Tx, k MobileMailKey) (*mobileRows, error) {
	if !m.valid(k) {
		return nil, Denied
	}
	g := m.Grant
	if err := g.Check(ctx, tx); err != nil {
		return nil, err
	}
	if err := g.lockOwner(ctx, tx, k.Owner); err != nil {
		return nil, err
	}
	// Absent-key exclusion precedes lookup. A unique EntryClaim is still
	// mandatory for all writes, including conflicts with other entry actions.
	var held bool
	if tx.QueryRowContext(ctx, `SELECT pg_try_advisory_xact_lock(hashtextextended($1,0))`, g.Environment+":"+g.ClaimID).Scan(&held) != nil || !held {
		return nil, Unavailable
	}
	f, n, err := m.Vault.Load(ctx, tx, k.Request.FlowID)
	if err != nil {
		return nil, err
	}
	if n == 0 || f.req != k.Request || f.owner != k.Owner {
		return nil, Stale
	}
	sample, err := g.authorized(ctx, tx, g.cutoff(nil, k.Request.Until))
	if err != nil {
		return nil, err
	}
	at := sample.db
	s := MobileMailState{At: at, Owner: k.Owner, Device: k.Request.Device, Platform: k.Request.Platform, Installation: k.Installation, Lifetime: k.Lifetime, Eligible: true, Exists: true, Flow: f}
	key := k.internal()
	if err = key.live(s.internal()); err != nil {
		return nil, err
	}
	if !key.q.matches(f, s.internal().snapshot()) {
		return nil, Stale
	}
	return &mobileRows{source: m, state: s, tx: tx, turn: challengeTurn{grant: g, vault: m.Vault,
		binding: key.q.binding(), old: f, version: n, at: at, limits: m.Limits}}, nil
}

func (v FlowVault) mobileAAD(claim, id string, n uint64) []byte {
	b, _ := json.Marshal([]any{"authority.mobile_mail.v1", v.Environment, claim, id, n})
	return b
}

func (v FlowVault) openMobile(ctx context.Context, claim, id string, n uint64, sealed []byte) (MobileMailFact, error) {
	var zero MobileMailFact
	if enrollmentOTPNil(ctx) || ctx.Err() != nil || v.Open == nil || len(sealed) == 0 || len(sealed) > 131072 {
		return zero, Unavailable
	}
	input := bytes.Clone(sealed)
	defer clear(input)
	raw, err := v.Open(ctx, v.mobileAAD(claim, id, n), input)
	defer clear(raw)
	var r mobileRecord
	if err != nil || len(raw) == 0 || len(raw) > 65536 || bytes.Equal(raw, sealed) ||
		json.Unmarshal(raw, &r) != nil || ctx.Err() != nil {
		return zero, Unavailable
	}
	f := MobileMailFact{Key: r.Key, Next: r.Next.flow(), Dispatch: r.Dispatch, Denied: r.Denied}
	if !r.VerifiedAt.IsZero() || !r.PINUntil.IsZero() {
		f.PIN = MobileMailPINRecord{f.Key, f.Next, r.VerifiedAt, r.PINUntil}
	}
	check, err := json.Marshal(r)
	defer clear(check)
	if err != nil || !bytes.Equal(raw, check) || r.Next != snapshotFlow(f.Next) || f.Key.Request.FlowID != id || !validFlowRecord(id, f.Next) {
		return zero, Denied
	}
	if _, err = f.internal(); err != nil {
		return zero, err
	}
	return f, nil
}

func (r *mobileRows) Lookup(ctx context.Context, op string) (MobileMailFact, bool, error) {
	var zero MobileMailFact
	t := &r.turn
	g := t.grant
	if r.looked || op != g.Operation || g.Check(ctx, r.tx) != nil {
		return zero, false, Denied
	}
	r.looked = true
	const q = `SELECT action=$3 AND device=$4 AND installation=$5 AND binding=$6 AND until_at=$7
 AND finalized_at IS NOT NULL AND finalized_at>=admitted_at AND finalized_at<=clock_timestamp()
 AND finalized_at<until_at AND until_at>clock_timestamp() AND (issue_ref IS NOT NULL)=(action='sendOTP'),denied
 FROM authority.entry_claim WHERE environment=$1 AND claim_id=$2 FOR UPDATE`
	var same, denied bool
	err := r.tx.QueryRowContext(ctx, q, g.Environment, g.ClaimID, g.Action, g.Device, g.Installation, g.Binding, g.deadline()).Scan(&same, &denied)
	if errors.Is(err, sql.ErrNoRows) && ctx.Err() == nil {
		r.absent = true
		return zero, false, nil
	}
	if err != nil {
		return zero, false, Unavailable
	}
	if !same {
		return zero, false, Stale
	}
	var sealed []byte
	// The claim and authoritative version are already locked. Both mobile
	// rows are append-only under this role. Their serializable snapshot is
	// sufficient and a row lock would require UPDATE on immutable evidence.
	if r.tx.QueryRowContext(ctx, `SELECT sealed FROM authority.mobile_mail WHERE environment=$1 AND claim_id=$2 AND flow_id=$3 AND flow_version=$4`, g.Environment, g.ClaimID, t.binding.FlowID, t.version).Scan(&sealed) != nil {
		return zero, false, Stale
	}
	f, err := t.vault.openMobile(ctx, g.ClaimID, t.binding.FlowID, t.version, sealed)
	if err != nil {
		return zero, false, err
	}
	if f.Key != r.source.Key || f.Next != t.old || f.Denied != denied || !f.PIN.Until.IsZero() && f.PIN.Until != r.source.PINUntil {
		return zero, false, Stale
	}
	if g.Action == "sendOTP" {
		reply := map[string]any{"challenge_id": t.binding.ChallengeID, "expires_at": f.Dispatch.Expires.UnixMilli(), "retry_at": f.Dispatch.Retry.UnixMilli()}
		expires, err := g.issuanceReply(ctx, r.tx, reply, true)
		if err != nil || !expires.Equal(f.Dispatch.Expires) {
			return zero, false, Stale
		}
	}
	return f, true, nil
}

func (r *mobileRows) Load(ctx context.Context, k MobileMailKey) (MobileMailLoad, error) {
	var zero MobileMailLoad
	t := &r.turn
	g := t.grant
	if !r.absent || r.loaded || k != r.source.Key || t.old.step != Mail || t.old.mailOK || t.version >= maxEntryNumber {
		return zero, Stale
	}
	r.absent = false
	claimed, err := g.Claim(ctx, r.tx, k.Operation, k.Action)
	if err != nil {
		return zero, err
	}
	if claimed.Before(t.at) {
		return zero, Expired
	}
	if err := t.lockChallenge(ctx, r.tx, claimed); err != nil {
		return zero, err
	}
	if k.Action == "checkOTP" && !t.at.Before(r.source.PINUntil) {
		return zero, Expired
	}
	r.loaded = true
	r.state.At = t.at
	// host.mobileOTPRows.Load must reject pre-populated capabilities. It
	// calls OTPClaim.capabilities on this exact tx, key and verified time
	// and attaches budget/proof before returning to mobileMailWrite.
	if enrollmentOTPNil(ctx) || ctx.Err() != nil || !r.source.valid(k) {
		return zero, Unavailable
	}
	return MobileMailLoad{State: r.state, Limits: t.limits, PINUntil: r.source.PINUntil}, nil
}

func (r *mobileRows) StageCAS(ctx context.Context, k MobileMailKey, original MobileMailState, f MobileMailFact) error {
	t := &r.turn
	g := t.grant
	if !r.loaded || r.staged != (MobileMailFact{}) || original != r.state || k != r.source.Key || f.Key != k ||
		enrollmentOTPNil(ctx) || ctx.Err() != nil {
		return Stale
	}
	r.loaded = false
	if _, err := f.internal(); err != nil {
		return err
	}
	if k.Action == "checkOTP" && !f.Denied && (f.PIN.VerifiedAt != t.at || f.PIN.Until != r.source.PINUntil) {
		return Denied
	}
	deadline := g.cutoff(nil, t.old.otp.expires)
	var reply map[string]any
	if k.Action == "sendOTP" {
		if err := t.issuance(f.Next, f.Dispatch); err != nil {
			return err
		}
		reply = map[string]any{"challenge_id": k.ChallengeID, "expires_at": f.Dispatch.Expires.UnixMilli(), "retry_at": f.Dispatch.Retry.UnixMilli()}
		deadline = g.cutoff(reply, f.Dispatch.Expires)
	} else {
		matched, err := t.checked(ctx, r.tx, f.Next)
		if err != nil {
			return err
		}
		if matched == f.Denied {
			return Denied
		}
		if matched {
			if f.PIN.Until.Before(deadline) {
				deadline = f.PIN.Until
			}
			reply = map[string]any{"next": string(PIN), "revision": int64(t.version + 1)}
		}
	}
	sample, err := g.authorized(ctx, r.tx, deadline)
	if err != nil {
		return err
	}
	if sample.db.Before(t.at) {
		return Expired
	}
	if err := RequireMobileDeadline(ctx, r.tx, "authority.mobile_mail"); err != nil {
		return err
	}
	if k.Action == "sendOTP" {
		err = t.vault.SaveIssued(ctx, r.tx, k.Request.FlowID, t.version, f.Next, g, t.at)
	} else {
		err = t.vault.Save(ctx, r.tx, k.Request.FlowID, t.version, f.Next)
	}
	if err != nil {
		return err
	}
	record := mobileRecord{k, snapshotFlow(f.Next), f.Dispatch, f.Denied, f.PIN.VerifiedAt, f.PIN.Until}
	raw, err := json.Marshal(record)
	defer clear(raw)
	if err != nil || len(raw) > 65536 {
		return Unavailable
	}
	input := bytes.Clone(raw)
	defer clear(input)
	sealed, err := t.vault.Seal(ctx, t.vault.mobileAAD(g.ClaimID, k.Request.FlowID, t.version+1), input)
	if err != nil || len(sealed) == 0 || len(sealed) > 131072 || bytes.Equal(raw, sealed) || ctx.Err() != nil {
		return Unavailable
	}
	const q = `INSERT INTO authority.mobile_mail(environment,claim_id,flow_id,flow_version,admitted_at,until_at,sealed) VALUES($1,$2,$3,$4,$5,$6,$7)`
	res, err := r.tx.ExecContext(ctx, q, g.Environment, g.ClaimID, k.Request.FlowID, t.version+1, t.at, deadline, sealed)
	if err != nil || enrollmentOTPNil(res) || ctx.Err() != nil {
		return Unavailable
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return Stale
	}
	if n, err := g.Finish(ctx, r.tx, reply, f.Denied); err != nil || n != 1 {
		return Unavailable
	}
	if !sample.before(deadline) {
		return Expired
	}
	r.staged = f
	r.deadline = deadline
	return nil
}

func (r *mobileRows) Recheck(ctx context.Context, k MobileMailKey, old MobileMailState, f MobileMailFact) (time.Time, error) {
	t := &r.turn
	if r.staged != f || k != f.Key || old != r.state || k != r.source.Key || t.grant.Check(ctx, r.tx) != nil || t.grant.lockOwner(ctx, r.tx, k.Owner) != nil {
		return time.Time{}, Denied
	}
	next, n, err := t.vault.Load(ctx, r.tx, k.Request.FlowID)
	if err != nil || next != f.Next || n != t.version+1 {
		return time.Time{}, Stale
	}
	if err = RequireMobileDeadline(ctx, r.tx, "authority.mobile_mail"); err != nil {
		return time.Time{}, err
	}
	end, err := t.grant.authorized(ctx, r.tx, r.deadline)
	if err != nil {
		return time.Time{}, err
	}
	if end.db.Before(t.at) || !end.before(r.deadline) {
		return time.Time{}, Expired
	}
	return end.db, nil
}

func (m SQLMobileMail) ReadCommitted(ctx context.Context, db *sql.DB, k MobileMailKey) (MobileMailRead, bool, error) {
	var zero MobileMailRead
	if db == nil || enrollmentOTPNil(ctx) || ctx.Err() != nil || k != m.Key {
		return zero, false, Denied
	}
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return zero, false, Unavailable
	}
	defer tx.Rollback()
	rows, err := m.lock(ctx, tx, k)
	if err != nil {
		return zero, false, err
	}
	f, ok, err := rows.Lookup(ctx, k.Operation)
	if err != nil {
		return zero, false, err
	}
	s := rows.state
	until := k.Request.Until
	if ok && k.Action == "sendOTP" {
		until = time.UnixMilli(f.Dispatch.Expires.UnixMilli()).UTC()
	} else if ok && !f.Denied {
		until = f.PIN.Until
	}
	s.At, err = m.finish(ctx, tx, s.At, until)
	if err != nil {
		return zero, false, err
	}
	if !ok {
		return zero, false, nil
	}
	return MobileMailRead{Fact: f, Committed: true, Current: s}, true, nil
}

// Give performs the handoff to the locked PIN authority exactly once by
// accepting a reference. A duplicate or ambiguous handoff is never repeated.
func (m SQLMobileMail) Give(ctx context.Context, db *sql.DB, k MobileMailKey, pin MailPIN) error {
	if db == nil || enrollmentOTPNil(ctx) || ctx.Err() != nil || k != m.Key || k.Action != "checkOTP" {
		return Denied
	}
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return Unavailable
	}
	defer tx.Rollback()
	rows, err := m.lock(ctx, tx, k)
	if err != nil {
		return err
	}
	f, ok, err := rows.Lookup(ctx, k.Operation)
	if err != nil || !ok || f.Denied {
		return Stale
	}
	fact, err := f.internal()
	if err != nil || fact.pin != pin.record || RequireMobileDeadline(ctx, tx, "authority.mobile_handoff") != nil {
		return Denied
	}
	at, err := entryNow(ctx, tx)
	if err != nil || at.Before(rows.state.At) || !at.Before(m.Grant.deadline()) ||
		!pin.Matches(at, f.Next, k.Owner, k.Request.Platform, k.Request.Device, k.Request.FlowID, k.ChallengeID, k.Operation, k.Installation, k.Lifetime) {
		return Denied
	}
	g := m.Grant
	const q = `INSERT INTO authority.mobile_handoff(environment,claim_id,admitted_at,until_at) VALUES($1,$2,$3,$4) ON CONFLICT DO NOTHING`
	res, err := tx.ExecContext(ctx, q, g.Environment, g.ClaimID, at, f.PIN.Until)
	if err != nil || enrollmentOTPNil(res) || ctx.Err() != nil {
		return Unavailable
	}
	n, err := res.RowsAffected()
	if err != nil || n != 1 {
		return Stale
	}
	_, err = m.finish(ctx, tx, at, f.PIN.Until)
	return err
}

// AcceptedMailPIN reads only the immutably accepted Verify fact. The caller
// locks its own current PIN authority, installation and lifetime in tx and
// compares MailPIN.Matches with the independently admitted PIN command.
func (v FlowVault) AcceptedMailPIN(ctx context.Context, tx *sql.Tx, claim, id string, version uint64) (MailPIN, time.Time, error) {
	var zero MailPIN
	var none time.Time
	if !v.ready(ctx, tx, id) || !entryRef.MatchString(claim) || version < 2 || version > maxEntryNumber {
		return zero, none, Denied
	}
	const q = `SELECT m.sealed,h.until_at,c.device,c.installation,m.admitted_at FROM authority.mobile_mail m
 JOIN authority.mobile_handoff h USING(environment,claim_id) JOIN authority.entry_claim c USING(environment,claim_id)
 WHERE m.environment=$1 AND m.claim_id=$2 AND m.flow_id=$3 AND m.flow_version=$4 AND c.action='checkOTP'
 AND NOT c.denied AND c.finalized_at IS NOT NULL AND c.finalized_at>=m.admitted_at
 AND c.finalized_at<m.until_at AND h.admitted_at>=c.finalized_at AND h.admitted_at<c.until_at
 AND h.admitted_at<=clock_timestamp() AND h.until_at>clock_timestamp() FOR SHARE OF c`
	var sealed []byte
	var until, verified time.Time
	var device, installation string
	if tx.QueryRowContext(ctx, q, v.Environment, claim, id, version).Scan(&sealed, &until, &device, &installation, &verified) != nil {
		return zero, none, Denied
	}
	f, err := v.openMobile(ctx, claim, id, version, sealed)
	if err != nil || f.Denied || f.Key.Action != "checkOTP" || !until.Equal(f.PIN.Until) ||
		!verified.Equal(f.PIN.VerifiedAt) || device != f.Key.Request.Device || installation != f.Key.Installation {
		return zero, none, Denied
	}
	fact, err := f.internal()
	if err != nil {
		return zero, none, err
	}
	at, err := entryNow(ctx, tx)
	if err != nil || at.Before(verified) || !at.Before(until) {
		return zero, none, Expired
	}
	return MailPIN{record: fact.pin}, f.PIN.Until, nil
}
