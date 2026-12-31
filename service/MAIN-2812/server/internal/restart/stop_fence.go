package restart

import (
	"crypto/sha256"
	"database/sql"
	"maps"
	"time"

	a "ultratel.local/chat/internal/access"
	c "ultratel.local/chat/internal/chatcore"
	d "ultratel.local/chat/internal/devices"
)

// A fresh login may observe a historical, expired session. Pin that row
// without using it as authority. A ticket-bound stop (including stop-only
// replacement) additionally needs the same live deadline through commit.
type actorLifetime struct {
	issued uint64
	until  time.Time
	bound  bool
}

// Check the complete SQL counterpart of the encrypted actor. For a bound
// actor the database clock is sampled on the locked row as the last check.
// A revoked actor retains its opaque history only in the protected registry.
func (t *sqlRestartTx) actorRow(scope a.Scope, m d.Device, life actorLifetime) error {
	ctx, tx, env := t.ctx, t.tx, t.auth.Environment
	if m.ID != scope.Device || life.bound && life.until.IsZero() {
		return c.Stale
	}
	if m.Session == "" && !m.Revoked {
		const absent = `SELECT NOT EXISTS(SELECT FROM authority.device
 WHERE environment=$1 AND account_id=$2 AND generation=$3 AND device_id=$4)`
		var ok bool
		if !life.until.IsZero() || !m.PendingRestart(scope) && m.Attempts.Failures == 0 ||
			tx.QueryRowContext(ctx, absent, env, scope.Account, scope.Generation, scope.Device).Scan(&ok) != nil || !ok || ctx.Err() != nil {
			return c.Stale
		}
		return nil
	}
	issued := life.issued
	if issued == 0 {
		issued = t.accountEpoch
	}
	var blocked, digest, deadline any
	if !m.Attempts.Until.IsZero() {
		blocked = m.Attempts.Until
	}
	if !m.Revoked {
		sum := sha256.Sum256([]byte(m.Session))
		digest = sum[:]
	}
	if !life.until.IsZero() {
		deadline = life.until
	}
	const projected = `SELECT NOT $17::boolean OR clock_timestamp()<valid_until FROM authority.device
 WHERE environment=$1 AND account_id=$2 AND generation=$3 AND device_id=$4 AND pin_epoch=$5
 AND device_epoch=$6 AND revision=$7 AND platform=$8 AND issued_epoch=$9 AND failures=$10
 AND blocked_until IS NOT DISTINCT FROM $11::timestamptz AND revoked=$12 AND unlocked=$13
 AND remote_locked=$14 AND session_digest IS NOT DISTINCT FROM $15::bytea AND isfinite(valid_until)
 AND ($16::timestamptz IS NULL OR valid_until=$16) FOR UPDATE`
	var ok bool
	if tx.QueryRowContext(ctx, projected, env, scope.Account, scope.Generation, scope.Device, scope.PinEpoch,
		m.Epoch, m.Revision, m.Info.Platform, issued, m.Attempts.Failures, blocked, m.Revoked,
		m.Unlocked, m.Remote, digest, deadline, life.bound).Scan(&ok) != nil || !ok || ctx.Err() != nil {
		return c.Stale
	}
	return nil
}

// The expected registry is a private copy of the ordered observation.
// It never adopts a row returned by a callback as its expected successor.
type stopFence struct {
	scope            a.Scope
	want             d.Registry
	version, account uint64
	devices          int64
	life             actorLifetime
	confirmed        bool
}

func (t *sqlRestartTx) captureStop() (stopFence, error) {
	s := t.order.Current
	f := stopFence{scope: s, want: t.order.State.Registry.Copy(), version: t.version, account: t.accountVersion}
	m, ok := f.want.Machines[s.Device]
	if !ok || !m.Remote || m.Revoked || m.Unlocked || m.ID != s.Device || f.want.Scope(m.ID) != s || !f.want.EraseSet ||
		f.version == 0 || f.account == 0 || t.stop != nil || (m.Session != "") != t.originalUntil.Valid {
		return stopFence{}, c.Stale
	}
	const count = `SELECT devices FROM d1.accounts WHERE id=$1 AND generation=$2
 AND version=$3 AND epoch=$4 AND status='active' FOR UPDATE`
	if t.tx.QueryRowContext(t.ctx, count, s.Account, s.Generation, f.account, t.accountEpoch).Scan(&f.devices) != nil || f.devices != t.originalDevices || f.devices < 0 {
		return stopFence{}, c.Stale
	}
	if m.Session != "" {
		const lifetime = `SELECT valid_until FROM authority.device
 WHERE environment=$1 AND account_id=$2 AND generation=$3 AND device_id=$4
 AND device_epoch=$5 AND revision=$6 AND remote_locked AND NOT revoked
 AND isfinite(valid_until) FOR UPDATE`
		if t.tx.QueryRowContext(t.ctx, lifetime, t.auth.Environment, s.Account, s.Generation, m.ID,
			m.Epoch, m.Revision).Scan(&f.life.until) != nil || f.life.until.IsZero() || !t.originalUntil.Valid || !t.originalUntil.Time.Equal(f.life.until) {
			return stopFence{}, c.Stale
		}
	}
	return f, nil
}

// Only successful revocation of the bound original advances either row.
// Preserve the remote lock and the opaque historical session for release.
func (f *stopFence) retire() {
	m := f.want.Machines[f.scope.Device]
	m.Epoch++
	m.Revision++
	m.Revoked = true
	m.Unlocked = false
	f.want.Machines[m.ID] = m
	f.version++
	f.account++
	f.devices--
}

func (f *stopFence) check(t *sqlRestartTx) error {
	ctx, tx, auth, s := t.ctx, t.tx, t.auth, f.scope
	// Snapshot the ciphertext before invoking the opener. A callback
	// with access to this transaction must not swap the protected image
	// under an unchanged version after it has been authenticated.
	var image []byte
	const pin = `SELECT sha256(sealed) FROM authority.registry
 WHERE environment=$1 AND account_id=$2 AND generation=$3 AND version=$4 FOR UPDATE`
	if tx.QueryRowContext(ctx, pin, auth.Environment, s.Account, s.Generation, f.version).Scan(&image) != nil ||
		len(image) != sha256.Size {
		return c.Stale
	}
	got, version, err := auth.Registry.Load(ctx, tx, s)
	if err != nil || version != f.version || got.Owner != f.want.Owner ||
		got.EraseSet != f.want.EraseSet || !maps.Equal(got.Machines, f.want.Machines) {
		return c.Stale
	}
	m := f.want.Machines[s.Device]
	if f.life.bound && !m.Revoked {
		if _, err := auth.Registry.CheckTicket(ctx, tx, got, d.Ticket{Scope: s, Session: m.Session, Epoch: m.Epoch}); err != nil {
			return c.Stale
		}
	}
	if !auth.live(ctx, auth.Pin) {
		return c.Denied
	}
	const head = `SELECT 1 FROM d1.control h JOIN d1.accounts a ON a.id=$2 AND a.generation=$3
 JOIN authority.principal p ON (p.environment,p.account_id,p.generation)=(h.environment,a.id,a.generation)
 JOIN authority.registry r ON (r.environment,r.account_id,r.generation)=(p.environment,p.account_id,p.generation)
 WHERE h.singleton AND h.environment=$1 AND h.revision=$4 AND a.status='active'
 AND a.epoch=$5 AND a.version=$6 AND a.devices=$7 AND a.phone_index=$12 AND p.revision=$8 AND p.pin_epoch=$9
 AND r.environment=h.environment AND r.version=$10 AND sha256(r.sealed)=$11
 AND NOT EXISTS(SELECT FROM authority.retired z WHERE
 (z.environment,z.account_id,z.generation)=(h.environment,a.id,a.generation))
 FOR SHARE OF h,a,p,r`
	var n int
	if tx.QueryRowContext(ctx, head, auth.Environment, s.Account, s.Generation, t.policy,
		t.accountEpoch, f.account, f.devices, f.want.Owner.Revision, s.PinEpoch, f.version, image, t.phoneIndex).Scan(&n) != nil || n != 1 {
		return c.Stale
	}
	if t.done {
		if err := t.terminalRow("stopped"); err != nil {
			return err
		}
	}
	return t.actorRow(s, m, f.life)
}

// BeforeCommit is shared by the direct store and ordered dispatch. The
// caller has checked the supervisor after all service and quota callbacks.
// Reconciliation and durable replay must never depend on a live old ticket.
func (t *sqlRestartTx) BeforeCommit(tx *sql.Tx, p RecoveryPin) error {
	if t == nil || tx == nil || t.tx != tx || p != t.auth.Pin || !t.authorized ||
		!t.verified || !t.looked || !t.done || t.ctx.Err() != nil {
		return c.Denied
	}
	if t.order == nil && t.plan == nil && t.stop == nil {
		return nil
	}
	if t.readOnly || t.order == nil || t.order.Original != p.Original {
		return c.Stale
	}
	if t.order.Remote == "unordered" {
		if t.plan != nil || t.stop == nil || !t.stop.confirmed || t.stop.scope != t.order.Current {
			return c.Stale
		}
		return t.stop.check(t)
	}
	if t.stop != nil || t.plan == nil || !t.prepared || !t.fenced || t.plan.Receipt.Original != p.Original {
		return c.Stale
	}
	return t.cutoverRow()
}

// Pin the exact terminal bytes before the opener and the final supervisor
// see the transaction. A re-sealed or replaced result is not that terminal.
type terminalProof struct {
	state, reference string
	digest           [sha256.Size]byte
}

// A consumed origin belongs to the preceding committed transaction.
// Pin both sealed records before decoding either one. The result must
// remain resolvable using this same intent and one-use permit.
type intentProof struct {
	origin, dispatch []byte
	permit           [sha256.Size]byte
}

func (t *sqlRestartTx) pinIntent(permit string) error {
	p := &t.intent
	if permit == "" || p.origin != nil || p.dispatch != nil {
		return c.Denied
	}
	p.permit = sha256.Sum256([]byte(permit))
	const intent = `SELECT sha256(sealed),sha256(dispatch_binding) FROM authority.restart_intent
 WHERE environment=$1 AND claim_id=$2 AND phase='consumed' AND consumed_digest=$3
 AND xmin<>pg_current_xact_id()::xid FOR UPDATE`
	if t.tx.QueryRowContext(t.ctx, intent, t.auth.Environment, t.auth.ClaimID, p.permit[:]).Scan(&p.origin, &p.dispatch) != nil ||
		len(p.origin) != sha256.Size || len(p.dispatch) != sha256.Size || t.ctx.Err() != nil {
		return c.Denied
	}
	return nil
}

func (t *sqlRestartTx) terminalRow(state string) error {
	p := t.terminal
	if p.state != state {
		return c.Stale
	}
	const q = `SELECT 1 FROM authority.restart_terminal r
 JOIN authority.restart_intent i USING(environment,claim_id)
 WHERE environment=$1 AND claim_id=$2 AND r.state=$3
 AND COALESCE(r.receipt_ref,'')=$4 AND sha256(r.sealed)=$5
 AND i.phase='consumed' AND i.consumed_digest=$6 AND sha256(i.sealed)=$7 AND sha256(i.dispatch_binding)=$8 AND i.xmin<>pg_current_xact_id()::xid
 FOR UPDATE OF r,i`
	var n int
	if t.tx.QueryRowContext(t.ctx, q, t.auth.Environment, t.auth.ClaimID, p.state, p.reference, p.digest[:], t.intent.permit[:], t.intent.origin, t.intent.dispatch).Scan(&n) != nil ||
		n != 1 || t.ctx.Err() != nil {
		return c.Stale
	}
	return nil
}

// Cutover normally already marks a later remote lock revoked. The
// exact same persisted representation is required for both the SQL
// writer and the final readback. Do not change the in-memory plan.
func successorImage(plan *Plan) (d.Registry, d.Device, int, error) {
	s := plan.Rotation.New
	reg := plan.Registry.Copy()
	m, ok := reg.Machines[s.Device]
	if !ok || !s.Valid() || s != reg.Scope(s.Device) || m.ID != s.Device || len(reg.Machines) != 1 ||
		m.Revision != 1 || m.Epoch != 1 || reg.EraseSet || reg.Owner.Revision != 1 ||
		plan.Receipt.NewAccount != s.Account || plan.Receipt.NewGeneration != s.Generation {
		return d.Registry{}, d.Device{}, 0, c.Stale
	}
	if plan.Ticket == (d.Ticket{}) {
		if !m.Remote || m.Unlocked || m.Session != "" {
			return d.Registry{}, d.Device{}, 0, c.Stale
		}
		m.Revoked = true
		reg.Machines[s.Device] = m
		return reg, m, 0, nil
	}
	if plan.Ticket.Scope != s || !reg.Current(plan.Ticket) || !m.Unlocked || m.Remote || m.Revoked {
		return d.Registry{}, d.Device{}, 0, c.Denied
	}
	return reg, m, 1, nil
}

// Only an ordered cutover enters this path. The old account epoch must
// advance even though its replacement always starts at epoch one.
func (t *sqlRestartTx) cutoverRow() error {
	ctx, tx, auth, plan := t.ctx, t.tx, t.auth, t.plan
	s, old := plan.Rotation.New, plan.Old
	want, m, count, err := successorImage(plan)
	if err != nil || t.phoneIndex == "" {
		return c.Stale
	}
	const pin = `SELECT sha256(sealed) FROM authority.registry
 WHERE environment=$1 AND account_id=$2 AND generation=$3 AND version=1 FOR UPDATE`
	var image []byte
	if tx.QueryRowContext(ctx, pin, auth.Environment, s.Account, s.Generation).Scan(&image) != nil || len(image) != sha256.Size {
		return c.Stale
	}
	got, version, err := auth.Registry.Load(ctx, tx, s)
	if err != nil || version != 1 || got.Owner != want.Owner || got.EraseSet || !maps.Equal(got.Machines, want.Machines) {
		return c.Stale
	}
	until := t.inventory.Until.UTC().Truncate(time.Microsecond)
	if count == 1 {
		_, err := auth.Registry.CheckTicket(ctx, tx, got, plan.Ticket)
		if err != nil {
			return c.Stale
		}
	}
	if !auth.live(ctx, auth.Pin) {
		return c.Denied
	}
	// No provider callbacks below this point.
	if err := t.terminalRow("committed"); err != nil {
		return err
	}
	const retired = `SELECT 1 FROM d1.accounts a
 JOIN authority.retired z ON (z.account_id,z.generation)=(a.id,a.generation)
 JOIN authority.restart_fence f ON (f.environment,f.account_id,f.generation)=(z.environment,z.account_id,z.generation)
 WHERE z.environment=$1 AND z.account_id=$2 AND z.generation=$3 AND z.policy_revision=$4
 AND a.epoch=$5 AND z.account_epoch=$5 AND a.version=$6 AND a.status='terminated' AND a.devices=0
 AND a.label='' AND a.username='' AND a.phone_index='' AND a.quota_bytes IS NULL
 AND f.claim_id=$7 AND f.ledger_offset=$8 AND f.cutover=$9
 AND NOT EXISTS(SELECT FROM authority.device WHERE environment=$1 AND account_id=$2 AND generation=$3
 AND (NOT revoked OR unlocked OR session_digest IS NOT NULL))
 AND NOT EXISTS(SELECT FROM authority.official WHERE environment=$1 AND account_id=$2 AND generation=$3 AND active)
 AND NOT EXISTS(SELECT FROM authority.lease WHERE environment=$1 AND account_id=$2 AND generation=$3 AND revoked_at IS NULL)
 AND NOT EXISTS(SELECT FROM m2.object_grants WHERE owner_id=$2 AND generation=$3 AND NOT revoked)
 FOR SHARE OF a,z,f`
	var n int
	if tx.QueryRowContext(ctx, retired, auth.Environment, old.ID, old.Generation, t.policy+1, t.accountEpoch+1, t.accountVersion+1,
		auth.ClaimID, plan.Ledger.Offset, plan.Receipt.CutoverSeq).Scan(&n) != nil || n != 1 {
		return c.Stale
	}
	const fresh = `SELECT 1 FROM authority.principal p
 JOIN authority.registry r USING(environment,account_id,generation)
 JOIN authority.known_installation k USING(environment,account_id,generation)
 JOIN authority.official o USING(environment,account_id,generation)
 JOIN d1.control h ON h.singleton AND h.environment=p.environment
 JOIN d1.accounts a ON (a.id,a.generation)=(p.account_id,p.generation)
 WHERE p.environment=$1 AND p.account_id=$2 AND p.generation=$3 AND p.pin_epoch=$4 AND p.revision=1
 AND r.version=1 AND sha256(r.sealed)=$5 AND k.installation=$6 AND k.device_id=$7
 AND o.room_id=$8 AND o.revision=1 AND o.active AND o.history_floor=0 AND o.cleared=0 AND o.cutover=$9
 AND h.revision=$10 AND a.status='active' AND a.epoch=1 AND a.version=1 AND a.devices=$11
 AND a.label=$12 AND a.username=$13 AND a.phone_index=$14
 AND NOT EXISTS(SELECT FROM authority.retired WHERE environment=$1 AND account_id=$2)
 AND NOT EXISTS(SELECT FROM authority.device WHERE environment=$1 AND account_id=$2 AND generation=$3 AND device_id<>$7)
 AND NOT EXISTS(SELECT FROM authority.known_installation WHERE environment=$1 AND account_id=$2 AND generation=$3 AND device_id<>$7)
 FOR SHARE OF p,r,k,o,h,a`
	if tx.QueryRowContext(ctx, fresh, auth.Environment, s.Account, s.Generation, s.PinEpoch, image, auth.Pin.Installation, s.Device,
		t.inventory.Official, plan.Receipt.CutoverSeq, t.policy+1, count, plan.Profile.Name, plan.Profile.Username, t.phoneIndex).Scan(&n) != nil || n != 1 {
		return c.Stale
	}
	if err := t.actorRow(s, m, actorLifetime{until: until, bound: true, issued: 1}); err != nil {
		return err
	}
	var now time.Time
	if tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now) != nil || t.ctx.Err() != nil ||
		now.Before(m.Info.LoginAt) || !now.Before(until) {
		return c.Stale
	}
	return nil
}
