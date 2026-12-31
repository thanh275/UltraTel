package devices

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"maps"
	"math"
	"reflect"
	"regexp"
	"time"
	"unicode/utf8"

	"ultratel.local/chat/internal/access"
	"ultratel.local/chat/internal/identity"
)

// RegistryVaultDDL is offline storage for the complete protected registry.
// authority.device is the separate per-session authorization projection.
const RegistryVaultDDL = `CREATE TABLE authority.registry (
 environment text NOT NULL, account_id text NOT NULL, generation bigint NOT NULL,
 version bigint NOT NULL CHECK(version>0),
 sealed bytea NOT NULL CHECK(octet_length(sealed) BETWEEN 1 AND 4194304),
 PRIMARY KEY(environment,account_id,generation),
 FOREIGN KEY(environment,account_id,generation) REFERENCES authority.principal
);
REVOKE ALL ON TABLE authority.registry FROM PUBLIC;`

// The local protector authenticates the associated data (first argument after
// ctx) and the entire payload. No remote I/O, plaintext storage or key material.
type RegistryVault struct {
	Environment string
	Seal, Open  func(context.Context, []byte, []byte) ([]byte, error)
}

type registryRecord struct {
	Format int
	Value  Registry
}

var registryRef = regexp.MustCompile(`^[A-Za-z0-9_-]{1,96}$`)

func (v RegistryVault) scope(s access.Scope, version uint64) []byte {
	data, _ := json.Marshal([]any{"authority.registry.v1", v.Environment, s.Account, s.Generation, version})
	return data
}

func registryContext(ctx any) bool {
	v := reflect.ValueOf(ctx)
	if !v.IsValid() {
		return false
	}
	switch v.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return !v.IsNil()
	}
	return true
}

// Return the exact current owner revision. Hold locks through caller commit.
func (v RegistryVault) principal(ctx context.Context, tx *sql.Tx, s access.Scope) (uint64, error) {
	if !registryContext(ctx) || ctx.Err() != nil || tx == nil || v.Seal == nil || v.Open == nil {
		return 0, identity.Unavailable
	}
	if !s.Valid() || !registryRef.MatchString(v.Environment) || !registryRef.MatchString(s.Account) ||
		!registryRef.MatchString(s.Device) || s.Generation > math.MaxInt64 || s.PinEpoch > math.MaxInt64 {
		return 0, identity.Denied
	}
	var n uint64
	if tx.QueryRowContext(ctx, `SELECT revision FROM d1.control WHERE singleton AND environment=$1
 AND current_setting('transaction_isolation')='serializable' FOR SHARE`, v.Environment).Scan(&n) != nil ||
		n == 0 || n > 9007199254740991 {
		return 0, identity.Unavailable
	}
	if tx.QueryRowContext(ctx, `SELECT epoch FROM d1.accounts WHERE id=$1 AND generation=$2
 AND status='active' FOR SHARE`, s.Account, s.Generation).Scan(&n) != nil || n == 0 {
		return 0, identity.Denied
	}
	const q = `SELECT revision FROM authority.principal p
 WHERE p.environment=$1 AND p.account_id=$2 AND p.generation=$3 AND p.pin_epoch=$4
 AND NOT EXISTS(SELECT FROM authority.retired r WHERE r.environment=p.environment AND
 r.account_id=p.account_id AND r.generation=p.generation) FOR SHARE OF p`
	if tx.QueryRowContext(ctx, q, v.Environment, s.Account, s.Generation, s.PinEpoch).Scan(&n) != nil || n == 0 || ctx.Err() != nil {
		return 0, identity.Denied
	}
	return n, nil
}

func registryPenaltyDuration(failures uint64) time.Duration {
	switch {
	case failures >= 15:
		return 30 * time.Minute
	case failures == 10:
		return 5 * time.Minute
	case failures == 5:
		return time.Minute
	}
	return 0
}

// PendingRestart is an installation observed at an authenticated erase
// challenge. It has never logged in or failed a PIN. It is kept only in
// the protected registry, with no handle, ticket or authority.device row.
// The shape alone never authorizes a restart.
func (m Device) PendingRestart(s access.Scope) bool {
	return s.Valid() && m.ID == s.Device && m.Revision == 1 && m.Epoch == 0 &&
		m.Session == "" && !m.Remote && !m.Revoked && !m.Unlocked &&
		m.Info.LoginAt.IsZero() && m.Info.LastSeen.After(time.Unix(0, 0)) &&
		(m.Info.Platform.Mobile() || m.Info.Platform.Desktop()) &&
		m.Attempts == (access.Attempt{Account: s.Account, Device: s.Device, Generation: s.Generation})
}

// ObserveRestart is called only for a fresh, verified erase PIN. Never
// replace a known machine, clear its penalty or resurrect a revoked session.
func (r *Registry) ObserveRestart(s access.Scope, info Info, at time.Time) error {
	return r.ObserveFlowRestart(s, info, at, identity.Flow{})
}

// ObserveFlowRestart checks the independent fresh PIN flow. An earlier
// session revocation does not cancel verified mail login. A linked desktop
// cannot supply that login. The registry and its old ticket stay untouched.
func (r *Registry) ObserveFlowRestart(s access.Scope, info Info, at time.Time, f identity.Flow) error {
	if r == nil || r.Machines == nil || r.Scope(s.Device) != s || !r.EraseSet {
		return identity.Denied
	}
	gate := r.State(s.Device)
	if gate.Revoked {
		// IP/AN PIN flows are verified through AcceptedMailPIN. Link
		// is desktop-only. The SQL writer also checks the actual class.
		if !f.CanEnterPIN(at, r.Owner, s.Device) || !f.MatchesDevice(s.Device, info.Platform) ||
			!f.MatchesPINClass("login", info.Platform) && info.Platform != "IP" && info.Platform != "AN" {
			return identity.Denied
		}
		gate.Revoked = false
	}
	if gate.Block(at) != access.Open {
		return identity.Denied
	}
	if m, ok := r.Machines[s.Device]; ok {
		if m.ID != s.Device || m.Revision == 0 || m.Info.Platform != info.Platform || at.Before(m.Info.LastSeen) {
			return identity.Stale
		}
		return nil
	}
	info.LoginAt = time.Time{}
	info.LastSeen = at.UTC()
	m := Device{ID: s.Device, Revision: 1, Info: info, Attempts: r.State(s.Device).Attempts}
	if !m.PendingRestart(s) {
		return identity.Denied
	}
	r.Machines[s.Device] = m
	return nil
}

func validateRegistry(s access.Scope, revision uint64, r Registry) bool {
	o := r.Owner
	// Restart provisions a new principal without a deletion PIN. Only its
	// separate bootstrap may create that state. Save never downgrades it.
	if r.Scope(s.Device) != s || o.Revision != revision || revision == 0 || !registryRef.MatchString(o.PhoneRef) ||
		!registryRef.MatchString(o.MailRef) || (!r.EraseSet && (s.Generation <= 1 || s.PinEpoch <= 1)) || len(r.Machines) == 0 {
		return false
	}
	sessions := make(map[string]bool, len(r.Machines))
	for key, m := range r.Machines {
		if !registryRef.MatchString(key) || key != m.ID || m.Revision == 0 || m.Revision > math.MaxInt64 ||
			m.Epoch > math.MaxInt64 || m.Attempts.Failures > math.MaxInt64 || !m.Attempts.For(r.Scope(key)) ||
			(!m.Info.Platform.Mobile() && !m.Info.Platform.Desktop()) ||
			m.Attempts.RevokedFailureAt != 0 && !m.PendingRetry() ||
			m.Unlocked && (m.Session == "" || m.Remote || m.Revoked) {
			return false
		}
		for _, value := range []string{m.Session, m.Info.Name, m.Info.OS, m.Info.Build, m.Info.IP, m.Info.Region} {
			if !utf8.ValidString(value) {
				return false
			}
		}
		observed := r.EraseSet && m.PendingRestart(r.Scope(key))
		if m.Session == "" && !m.Revoked {
			// The only zero-failure exception is the exact first observation.
			if m.Attempts.Failures == 0 && !observed {
				return false
			}
		} else if m.Epoch == 0 {
			return false
		}
		if m.Session != "" {
			if sessions[m.Session] {
				return false
			}
			sessions[m.Session] = true
		}
		failures := m.Attempts.Failures
		// LastSeen is the first pending failure or the last successful
		// authentication. Later failures need not move it. Do not shorten
		// a tier below its earliest possible deadline, even on restore.
		period := registryPenaltyDuration(failures)
		penalty := period > 0
		if m.PendingRetry() && penalty && !m.Attempts.Until.Equal(time.UnixMicro(m.Attempts.RevokedFailureAt).Add(period)) {
			return false
		}
		if penalty && m.Attempts.Until.Before(m.Info.LastSeen.Add(period)) {
			return false
		}
		if penalty == m.Attempts.Until.IsZero() ||
			penalty && (m.Attempts.Until.Year() < 1 || m.Attempts.Until.Year() > 9999) ||
			m.Info.LoginAt.IsZero() && failures == 0 && !observed {
			return false
		}
		// Admit sets both stamps; an initially unsuccessful unlock records
		// only LastSeen. Revoking the latter must not invent a login.
		if m.Info.LastSeen.IsZero() || m.Info.LastSeen.Year() < 1 || m.Info.LastSeen.Year() > 9999 ||
			m.Session != "" && m.Info.LoginAt.IsZero() ||
			!m.Info.LoginAt.IsZero() && (m.Info.LoginAt.Year() < 1 || m.Info.LoginAt.Year() > 9999 || m.Info.LastSeen.Before(m.Info.LoginAt)) ||
			m.Session == "" && !m.Revoked && !m.Info.LoginAt.IsZero() ||
			m.Unlocked && (m.Attempts.Failures != 0 || !m.Attempts.Until.IsZero()) {
			return false
		}
	}
	return true
}

func canonicalRegistry(r Registry) Registry {
	detached := r.Copy()
	for key, m := range detached.Machines {
		m.Info.LoginAt = m.Info.LoginAt.UTC()
		m.Info.LastSeen = m.Info.LastSeen.UTC()
		m.Attempts.Until = m.Attempts.Until.UTC()
		detached.Machines[key] = m
	}
	return detached
}

func (v RegistryVault) Load(ctx context.Context, tx *sql.Tx, s access.Scope) (Registry, uint64, error) {
	rev, err := v.principal(ctx, tx, s)
	if err != nil {
		return Registry{}, 0, err
	}
	var version uint64
	var sealed []byte
	const q = `SELECT version,sealed FROM authority.registry WHERE environment=$1 AND account_id=$2 AND generation=$3 FOR UPDATE`
	if tx.QueryRowContext(ctx, q, v.Environment, s.Account, s.Generation).Scan(&version, &sealed) != nil ||
		version == 0 || len(sealed) == 0 || len(sealed) > 4194304 || ctx.Err() != nil {
		return Registry{}, 0, identity.Unavailable
	}
	raw, err := v.Open(ctx, v.scope(s, version), sealed)
	defer clear(raw)
	if err != nil || len(raw) == 0 || len(raw) > 2097152 || ctx.Err() != nil {
		return Registry{}, 0, identity.Unavailable
	}
	var record registryRecord
	if json.Unmarshal(raw, &record) != nil || record.Format != 1 || !validateRegistry(s, rev, record.Value) {
		return Registry{}, 0, identity.Denied
	}
	record.Value = canonicalRegistry(record.Value)
	canonical, err := json.Marshal(record)
	defer clear(canonical)
	if err != nil || !bytes.Equal(raw, canonical) || ctx.Err() != nil {
		return Registry{}, 0, identity.Denied
	}
	return record.Value, version, nil
}

// Access changes are confined to the admitted installation. Replay the same
// service methods used by ProjectAccess so a new platform or login is accepted
// only with a fresh session. Reopen may change LastSeen but not LoginAt.
func validRegistryAccess(old Registry, t Ticket, next Device, now time.Time) bool {
	s := t.Scope
	before := old.Machines[s.Device]
	if next.Info.LastSeen.Before(before.Info.LastSeen) || next.Info.LastSeen.After(now) ||
		!next.Info.LastSeen.After(time.Unix(0, 0)) {
		return false
	}
	if !next.Unlocked && next.Attempts != before.Attempts {
		return false // Only SavePINFailure may advance the penalty.
	}
	want := old.Copy()
	var err error
	switch {
	case next.Session != before.Session:
		_, err = want.Admit(s, next.Session, next.Info, next.Info.LoginAt)
	case next.Unlocked:
		_, err = want.Reopen(t, next.Info.LastSeen)
	default:
		// Relock after a restart PIN and a successful locked refresh have
		// the same effect. Neither may bypass a timed or remote lock.
		var status access.Status
		_, status, err = want.RefreshLocked(s, t.Session, before.Revision, now)
		if status != access.Open {
			return false
		}
	}
	return err == nil && want.Machines[s.Device] == next
}

// Check the entire canonical delta against one operation, never a collection
// of individually plausible field changes. The caller supplies the authenticated
// scope and binds the operation to its claim, proof, request and installation.
func validRegistryTurn(s access.Scope, old, next Registry, now time.Time) bool {
	for id := range old.Machines {
		if _, ok := next.Machines[id]; !ok {
			return false
		}
	}
	changes := 0
	var target string
	for id, n := range next.Machines {
		if old.Machines[id] != n {
			changes++
			target = id
		}
	}
	actor := old.Machines[s.Device]
	t := Ticket{Scope: s, Session: actor.Session, Epoch: actor.Epoch}
	if changes != 1 {
		// Only revoke_others can change multiple devices. It can also be a
		// no-op when no other eligible sessions exist. Never accept a subset.
		action := Action{Kind: "revoke_others", Target: s.Device, Revision: actor.Revision}
		want, _, err := old.ApplyDeviceAction(t, action, now)
		return err == nil && maps.Equal(want.Machines, next.Machines)
	}
	d, n := old.Machines[target], next.Machines[target]
	if target == s.Device {
		if d.Revoked && n.Revoked {
			// A failed retry preserves the retired binding, including its epoch.
			return false // A failed retry needs the authenticated decision time.
		}
		if n.Revoked {
			// EndOwnSession requires an unlocked actor. StopLocked may
			// instead retire the exact remote-locked restart binding.
			if !old.Current(t) || (!d.Unlocked && !d.Remote) {
				return false
			}
			d.Revision++
			d.Epoch++
			d.Unlocked = false
			d.Revoked = true
			return d == n
		}
		if n.Session == "" || n.Session != d.Session || n.Revision == d.Revision {
			return validRegistryAccess(old, t, n, now)
		}
		// A self rename, like any other rename, must preserve every
		// field except the normalized name and one revision increment.
	}
	action := Action{Target: target, Revision: d.Revision}
	switch {
	case !d.Revoked && n.Revoked:
		action.Kind = "revoke"
	case !d.Remote && n.Remote:
		action.Kind = "lock"
	case d.Remote && !n.Remote:
		action.Kind = "unlock"
	default:
		action.Kind, action.Name = "rename", n.Info.Name
	}
	want, _, err := old.ApplyDeviceAction(t, action, now)
	return err == nil && maps.Equal(want.Machines, next.Machines)
}

// Only trusted enrollment may use expected=0, after creating the principal.
// Existing changes are versioned together with device projections, membership
// fences, recognition and D1 count by the owning mutation transaction.
func (v RegistryVault) Save(ctx context.Context, tx *sql.Tx, s access.Scope, expected uint64, next Registry) error {
	return v.save(ctx, tx, s, expected, next, nil, time.Time{})
}

// Mirror the canonical unlock grant shape before any receipt write.
// Revalidate is a caller callback and runs only under our exclusive claim.
func validUnlockGrant(g identity.EntryGrant) bool {
	if g.Action != "unlock" || g.Revalidate == nil || g.Until.IsZero() ||
		g.Until.UTC().Year() < 1 || g.Until.UTC().Year() > 9999 ||
		len(g.Operation) == 0 || len(g.Operation) > 256 || g.Operation == g.ClaimID {
		return false
	}
	for i := 0; i < len(g.Operation); i++ {
		if g.Operation[i] < 0x21 || g.Operation[i] > 0x7e || g.Operation[i] == ',' {
			return false
		}
	}
	for _, id := range []string{g.Environment, g.Device, g.Installation, g.Binding, g.ClaimID} {
		if !registryRef.MatchString(id) {
			return false
		}
	}
	return true
}

// SaveRestartObservation is reserved for the PIN writer after it has
// replayed the authenticated RestartRole verdict. A spent proof alone
// is insufficient. The same transaction must bind the installation and
// record the independently authenticated restart intent before commit.
func (v RegistryVault) SaveRestartObservation(ctx context.Context, tx *sql.Tx, s access.Scope, expected uint64, next Registry, g identity.EntryGrant) error {
	if !registryContext(ctx) || ctx.Err() != nil || tx == nil || v.Seal == nil || v.Open == nil || !s.Valid() ||
		expected == 0 || expected >= math.MaxInt64 || !validUnlockGrant(g) || g.Environment != v.Environment || g.Device != s.Device ||
		!next.Machines[s.Device].PendingRestart(s) || g.Check(ctx, tx) != nil {
		return identity.Denied
	}
	return v.save(ctx, tx, s, expected, next, &g, time.Time{})
}

// SavePINFailure is for the protected classifier alone. Its decision
// clock is sampled after admission under the serializable writer lock.
// The same transaction rolls back on any error, including after sealing.
func (v RegistryVault) SavePINFailure(ctx context.Context, tx *sql.Tx, s access.Scope, expected uint64, next Registry, g identity.EntryGrant, at time.Time) error {
	if !registryContext(ctx) || ctx.Err() != nil || tx == nil || v.Seal == nil || v.Open == nil ||
		!registryRef.MatchString(v.Environment) || !registryRef.MatchString(s.Account) || !registryRef.MatchString(s.Device) ||
		expected == 0 || expected >= math.MaxInt64 ||
		!s.Valid() || s.Generation > math.MaxInt64 || s.PinEpoch > math.MaxInt64 ||
		!validUnlockGrant(g) || g.Environment != v.Environment || g.Device != s.Device ||
		at.IsZero() || at.UTC().Year() < 1 || at.UTC().Year() > 9999 || at.Nanosecond()%1000 != 0 || !at.UTC().Before(g.Until.UTC().Truncate(time.Microsecond)) {
		return identity.Denied
	}
	count := next.Machines[s.Device].Attempts.Failures
	if count == 0 || count > math.MaxInt64 {
		return identity.Denied
	}
	// Reserve the single application of the spent proof before calling
	// Revalidate, Open or Seal. A second CAS in the same transaction has a
	// different version but must not count this failed attempt a second time.
	const reserve = `INSERT INTO authority.applied_pin_failure
      (environment,claim_id,account_id,generation,pin_epoch,device,decided_at,target_version,failures)
      SELECT c.environment,c.claim_id,$6,$7,$8,c.device,$9,$10,$11
      FROM authority.entry_claim c JOIN authority.spent_pin p USING(environment,claim_id)
      JOIN authority.lock_entry_nonce($1,NULL,$12) n ON n.environment=c.environment AND n.claim_id=c.claim_id
       AND n.device=c.device AND n.installation=c.installation AND n.action=c.action AND n.binding=c.binding
      JOIN d1.control d ON d.singleton AND d.environment=n.environment AND d.revision=n.policy_revision
      WHERE c.environment=$1 AND c.claim_id=$2 AND c.device=$3 AND c.installation=$4 AND c.binding=$5
       AND c.action='unlock' AND c.admitted_tx=pg_current_xact_id() AND c.finalized_at IS NULL
       AND n.mode='execute' AND n.operation=$12 AND n.valid_until=c.until_at AND n.revoked_at IS NULL
       AND c.until_at=$13 AND NOT EXISTS(SELECT FROM authority.restart_intent i WHERE i.environment=c.environment AND i.claim_id=c.claim_id)
       AND c.admitted_at<=$9 AND $9<=p.consumed_at AND p.consumed_at<=clock_timestamp()
       AND p.xmin=pg_current_xact_id()::xid AND c.until_at>clock_timestamp()
       AND current_setting('transaction_isolation')='serializable' AND NOT pg_is_in_recovery()
      ON CONFLICT (environment,claim_id) DO NOTHING RETURNING target_version`
	var reserved uint64
	if tx.QueryRowContext(ctx, reserve, v.Environment, g.ClaimID, s.Device, g.Installation, g.Binding,
		s.Account, s.Generation, s.PinEpoch, at.UTC(), expected+1, count, g.Operation, g.Until.UTC().Truncate(time.Microsecond)).Scan(&reserved) != nil ||
		reserved != expected+1 || ctx.Err() != nil || g.Check(ctx, tx) != nil {
		return identity.Denied
	}
	return v.save(ctx, tx, s, expected, next, &g, at.UTC())
}

func (v RegistryVault) save(ctx context.Context, tx *sql.Tx, s access.Scope, expected uint64, next Registry, restart *identity.EntryGrant, failure time.Time) error {
	rev, err := v.principal(ctx, tx, s)
	if err != nil {
		return err
	}
	var recheck func() bool
	next = canonicalRegistry(next)
	if expected >= math.MaxInt64 || !validateRegistry(s, rev, next) {
		return identity.Denied
	}
	// Ordinary registry writes cannot replace the owner, the erasure
	// policy or a device fence, even if a caller knows the row version.
	if expected != 0 {
		old, version, err := v.Load(ctx, tx, s)
		if err != nil {
			return err
		}
		if version != expected || old.Owner != next.Owner || old.EraseSet != next.EraseSet {
			return identity.Stale
		}
		var now time.Time
		if tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now) != nil || now.IsZero() || ctx.Err() != nil {
			return identity.Unavailable
		}
		if !failure.IsZero() {
			m, present := next.Machines[s.Device]
			if !present || restart == nil || failure.After(now) || !ValidPINFailure(s, old.Machines[s.Device], m, failure) {
				return identity.Denied
			}
			want := old.Copy()
			want.Machines[s.Device] = m
			if !maps.Equal(want.Machines, next.Machines) {
				return identity.Denied
			}
			grant := *restart
			recheck = func() bool {
				if grant.Check(ctx, tx) != nil {
					return false
				}
				const live = `SELECT 1 FROM authority.entry_claim c JOIN authority.spent_pin p USING(environment,claim_id)
     JOIN authority.applied_pin_failure f ON f.environment=c.environment AND f.claim_id=c.claim_id
       AND f.xmin=pg_current_xact_id()::xid AND f.device=c.device AND f.decided_at=$7
       AND f.account_id=$10 AND f.generation=$11 AND f.pin_epoch=$12 AND f.target_version=$13 AND f.failures=$14
     JOIN authority.lock_entry_nonce($1,NULL,$6) n ON n.environment=c.environment AND n.claim_id=c.claim_id
       AND n.device=c.device AND n.installation=c.installation AND n.action=c.action AND n.binding=c.binding
     JOIN d1.control d ON d.singleton AND d.environment=n.environment AND d.revision=n.policy_revision
     WHERE c.environment=$1 AND c.claim_id=$2 AND c.device=$3 AND c.installation=$4 AND c.binding=$5
       AND c.action='unlock' AND c.admitted_tx=pg_current_xact_id() AND c.finalized_at IS NULL
       AND n.mode='execute' AND n.operation=$6 AND n.valid_until=c.until_at AND n.revoked_at IS NULL
       AND c.admitted_at<=$7 AND $7<=p.consumed_at AND p.consumed_at<=$8 AND p.xmin=pg_current_xact_id()::xid
       AND $8<=clock_timestamp() AND c.until_at=$9 AND c.until_at>clock_timestamp()
       AND NOT EXISTS(SELECT FROM authority.restart_intent i WHERE i.environment=c.environment AND i.claim_id=c.claim_id)
       AND current_setting('transaction_isolation')='serializable' AND NOT pg_is_in_recovery()`
				var one int
				return tx.QueryRowContext(ctx, live, v.Environment, grant.ClaimID, s.Device, grant.Installation, grant.Binding,
					grant.Operation, failure, now, grant.Until.UTC().Truncate(time.Microsecond),
					s.Account, s.Generation, s.PinEpoch, expected+1, m.Attempts.Failures).Scan(&one) == nil && one == 1 && ctx.Err() == nil
			}
			if !recheck() {
				return identity.Denied
			}
		} else if restart != nil {
			m := next.Machines[s.Device]
			want := old.Copy()
			if _, existed := old.Machines[s.Device]; existed || m.Info.LastSeen.After(now) ||
				want.ObserveRestart(s, m.Info, m.Info.LastSeen) != nil || !maps.Equal(want.Machines, next.Machines) {
				return identity.Denied
			}
			if !v.liveObservation(ctx, tx, s, *restart, m.Info.LastSeen, now) {
				return identity.Denied
			}
			recheck = func() bool { return v.liveObservation(ctx, tx, s, *restart, m.Info.LastSeen, now) }
		} else if !validRegistryTurn(s, old, next, now.UTC()) {
			return identity.Denied
		}
	} else {
		m, ok := next.Machines[s.Device]
		var now time.Time
		if tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now) != nil || now.IsZero() || ctx.Err() != nil {
			return identity.Unavailable
		}
		if !ok || !m.Info.LoginAt.After(time.Unix(0, 0)) || m.Info.LastSeen.After(now) || len(next.Machines) != 1 || !m.Unlocked || m.Revision != 1 || m.Epoch != 1 ||
			rev != 1 || s.Generation != 1 || s.PinEpoch != 1 || !next.EraseSet ||
			!m.Info.Platform.Mobile() || !m.Info.LoginAt.Equal(m.Info.LastSeen) {
			return identity.Denied
		}
	}
	raw, err := json.Marshal(registryRecord{1, next})
	defer clear(raw)
	if err != nil || len(raw) > 2097152 || ctx.Err() != nil {
		return identity.Unavailable
	}
	input := bytes.Clone(raw)
	defer clear(input)
	sealed, err := v.Seal(ctx, v.scope(s, expected+1), input)
	if err != nil || len(sealed) == 0 || len(sealed) > 4194304 || bytes.Equal(raw, sealed) || ctx.Err() != nil {
		return identity.Unavailable
	}
	if recheck != nil && !recheck() {
		return identity.Denied
	}
	var result sql.Result
	if expected == 0 {
		result, err = tx.ExecContext(ctx, `INSERT INTO authority.registry(environment,account_id,generation,version,sealed)
 VALUES($1,$2,$3,1,$4) ON CONFLICT (environment,account_id,generation) DO NOTHING`, v.Environment, s.Account, s.Generation, sealed)
	} else {
		result, err = tx.ExecContext(ctx, `UPDATE authority.registry SET version=version+1,sealed=$5
 WHERE environment=$1 AND account_id=$2 AND generation=$3 AND version=$4`, v.Environment, s.Account, s.Generation, expected, sealed)
	}
	if err != nil || result == nil || ctx.Err() != nil {
		return identity.Unavailable
	}
	n, err := result.RowsAffected()
	if err != nil || ctx.Err() != nil {
		return identity.Unavailable
	}
	if n != 1 {
		return identity.Stale
	}
	if recheck != nil && !recheck() {
		return identity.Denied
	}
	return nil
}

// A spent unlock alone is never sufficient. Only the one-use RestartActor
// writer can insert the sealed origin. For this first observation all four
// records must be new in the same serializable transaction. The caller
// rolls the whole transaction back after any error, including post-write.
func (v RegistryVault) liveObservation(ctx context.Context, tx *sql.Tx, s access.Scope, g identity.EntryGrant, seen, now time.Time) bool {
	if g.Check(ctx, tx) != nil {
		return false
	}
	const live = `SELECT 1 FROM authority.entry_claim c
 JOIN authority.spent_pin p USING(environment,claim_id)
 JOIN authority.restart_intent i USING(environment,claim_id)
 JOIN authority.known_installation k ON k.environment=c.environment AND k.account_id=$8 AND k.generation=$9
 AND k.device_id=c.device AND k.installation=c.installation
 JOIN authority.lock_entry_nonce($1,NULL,$10) n ON n.environment=c.environment AND n.claim_id=c.claim_id
 AND n.device=c.device AND n.installation=c.installation AND n.action=c.action AND n.binding=c.binding
 JOIN d1.control d ON d.singleton AND d.environment=n.environment AND d.revision=n.policy_revision
 WHERE c.environment=$1 AND c.claim_id=$2 AND c.device=$3 AND c.installation=$4 AND c.binding=$5
 AND c.action='unlock' AND c.admitted_tx=pg_current_xact_id() AND c.finalized_at IS NULL
 AND c.admitted_at<=$6 AND $6<=p.consumed_at AND p.consumed_at<=$7 AND c.until_at>clock_timestamp()
 AND n.mode='execute' AND n.operation=$10 AND n.revoked_at IS NULL AND n.valid_until=c.until_at AND c.until_at=$11
 AND p.xmin=pg_current_xact_id()::xid AND i.xmin=pg_current_xact_id()::xid AND k.xmin=pg_current_xact_id()::xid
 AND i.phase='fresh' AND i.dispatch_binding IS NULL AND i.consumed_digest IS NULL
 AND NOT EXISTS(SELECT FROM authority.device a WHERE a.environment=k.environment AND a.account_id=k.account_id
 AND a.generation=k.generation AND a.device_id=k.device_id)
 AND current_setting('transaction_isolation')='serializable'`
	var one int
	return tx.QueryRowContext(ctx, live, v.Environment, g.ClaimID, s.Device, g.Installation, g.Binding, seen, now,
		s.Account, s.Generation, g.Operation, g.Until.UTC().Truncate(time.Microsecond)).Scan(&one) == nil && one == 1 && ctx.Err() == nil
}
