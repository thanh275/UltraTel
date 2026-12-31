package devices

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"reflect"
	"sync/atomic"
	"time"

	"ultratel.local/chat/internal/access"
	"ultratel.local/chat/internal/identity"
)

// CheckTicket checks the current projection against a locked complete registry.
// This checks identity and lifetime only. A matching PIN-gate ticket can be
// locked, timed or remote and never grants access to content on its own.
func (v RegistryVault) CheckTicket(ctx context.Context, tx *sql.Tx, r Registry, t Ticket) (time.Time, error) {
	var zero time.Time
	if !r.Current(t) {
		return zero, identity.Denied
	}
	rev, err := v.principal(ctx, tx, t.Scope)
	if err != nil || r.Owner.Revision != rev {
		return zero, identity.Denied
	}
	m := r.Machines[t.Scope.Device]
	const q = `SELECT d.session_digest,d.valid_until,d.blocked_until
 FROM authority.device d JOIN d1.accounts a ON a.id=d.account_id AND a.generation=d.generation
 WHERE d.environment=$1 AND d.account_id=$2 AND d.generation=$3 AND d.device_id=$4
 AND d.pin_epoch=$5 AND d.device_epoch=$6 AND d.revision=$7 AND d.platform=$8
 AND d.remote_locked=$9 AND d.unlocked=$10 AND d.failures=$11 AND NOT d.revoked
 AND d.issued_epoch=a.epoch AND a.status='active' AND isfinite(d.valid_until) FOR UPDATE OF d`
	var digest []byte
	var deadline time.Time
	var blocked sql.NullTime
	s := t.Scope
	if tx.QueryRowContext(ctx, q, v.Environment, s.Account, s.Generation, s.Device, s.PinEpoch, t.Epoch, m.Revision,
		m.Info.Platform, m.Remote, m.Unlocked, m.Attempts.Failures).Scan(&digest, &deadline, &blocked) != nil {
		return zero, identity.Denied
	}
	expected := sha256.Sum256([]byte(t.Session))
	if subtle.ConstantTimeCompare(expected[:], digest) != 1 || blocked.Valid != !m.Attempts.Until.IsZero() ||
		blocked.Valid && !blocked.Time.Equal(m.Attempts.Until.Truncate(time.Microsecond)) {
		return zero, identity.Denied
	}
	var now time.Time
	if tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now) != nil || now.IsZero() || ctx.Err() != nil {
		return zero, identity.Unavailable
	}
	if !now.Before(deadline) {
		return zero, identity.Expired
	}
	return now.UTC(), nil
}

// Rotate must invalidate old protected handles and dependent content rights
// and install a fresh PIN-only proof in tx. The verifier binds the signed
// transport evidence to the exact current ticket and device revision.
// ControlRevision comes from the signed installation grant. A refresh
// body carries no revision and cannot bootstrap the installation.
type SQLRefreshRows struct {
	Grant           identity.EntryGrant
	Vault           RegistryVault
	Ticket          Ticket
	Platform        identity.Platform
	Revision        uint64
	ControlRevision uint64
	Rotate          func(context.Context, *sql.Tx, Ticket, Ticket) error
	used            atomic.Bool
	turn            *refreshTurn
}

type refreshTurn struct {
	tx      *sql.Tx
	grant   identity.EntryGrant
	control *identity.ControlTurn
	vault   RegistryVault
	rotate  func(context.Context, *sql.Tx, Ticket, Ticket) error
	locked  LockedRefresh
	version uint64
}

var _ RefreshRows = (*SQLRefreshRows)(nil)

func (r *SQLRefreshRows) LockRefresh(ctx context.Context, tx *sql.Tx, key string) (LockedRefresh, error) {
	var zero LockedRefresh
	if r == nil || !r.used.CompareAndSwap(false, true) || r.Rotate == nil {
		return zero, identity.Unavailable
	}
	g, v, t := r.Grant, r.Vault, r.Ticket
	platform, revision, previous, rotate := r.Platform, r.Revision, r.ControlRevision, r.Rotate
	if !platform.Desktop() && !platform.Mobile() {
		return zero, identity.Denied
	}
	if v.Environment != g.Environment || g.Device != t.Scope.Device || !t.Scope.Valid() || t.Session == "" ||
		t.Epoch == 0 || revision == 0 || revision > 9007199254740991 || previous == 0 || previous >= 9007199254740991 {
		return zero, identity.Denied
	}
	if _, err := g.Claim(ctx, tx, key, "refreshLocked"); err != nil {
		return zero, err
	}
	registry, n, err := v.Load(ctx, tx, t.Scope)
	if err != nil {
		return zero, err
	}
	if !registry.Current(t) || registry.Machines[g.Device].Revision != revision || registry.Machines[g.Device].Info.Platform != platform {
		return zero, identity.Stale
	}
	if _, err := v.CheckTicket(ctx, tx, registry, t); err != nil {
		return zero, err
	}
	control, err := g.LockControlRevision(ctx, tx, previous)
	if err != nil {
		return zero, err
	}
	at, err := v.CheckTicket(ctx, tx, registry, t)
	if err != nil || !at.Before(g.Until) {
		return zero, identity.Denied
	}
	locked := LockedRefresh{Registry: registry, Current: t, Revision: revision, At: at}
	r.turn = &refreshTurn{tx: tx, grant: g, control: control, vault: v, rotate: rotate, locked: locked, version: n}
	locked.Registry = registry.Copy()
	return locked, nil
}

// RetireLeases cuts the old epoch only. The caller holds the principal,
// registry and device locks and owns protected references outside this table.
func (v RegistryVault) RetireLeases(ctx context.Context, tx *sql.Tx, t Ticket) error {
	if ctx == nil || ctx.Err() != nil || tx == nil || !t.Scope.Valid() || t.Epoch == 0 || t.Session == "" || !registryRef.MatchString(v.Environment) {
		return identity.Unavailable
	}
	const q = `UPDATE authority.lease l SET revoked_at=d.revision FROM d1.control d
 WHERE d.singleton AND d.environment=$1 AND l.environment=d.environment
 AND l.account_id=$2 AND l.generation=$3 AND l.device_id=$4 AND l.device_epoch=$5 AND l.revoked_at IS NULL`
	if _, err := tx.ExecContext(ctx, q, v.Environment, t.Scope.Account, t.Scope.Generation, t.Scope.Device, t.Epoch); err != nil || ctx.Err() != nil {
		return identity.Unavailable
	}
	return nil
}

func (r *SQLRefreshRows) SaveRefresh(ctx context.Context, tx *sql.Tx, key string, old Ticket, next Registry, fresh Ticket, status access.Status) (int64, error) {
	if r == nil || r.turn == nil {
		return 0, identity.Unavailable
	}
	t := r.turn
	r.turn = nil
	if tx != t.tx || key != t.grant.Operation || old != t.locked.Current || t.control == nil || next.Machines == nil {
		return 0, identity.Denied
	}
	next = next.Copy()
	if err := t.grant.Check(ctx, tx); err != nil {
		return 0, err
	}
	want := t.locked.Registry.Copy()
	ticket, result, err := want.RefreshLocked(old.Scope, old.Session, t.locked.Revision, t.locked.At)
	if err != nil || ticket != fresh || result != status || !reflect.DeepEqual(want, next) {
		return 0, identity.Stale
	}
	current := old
	reply := map[string]any{"control_revision": int64(t.control.Next())}
	switch status {
	case access.Open:
		if old.Epoch == ^uint64(0) || fresh.Epoch != old.Epoch+1 || fresh.Session != old.Session ||
			fresh.Scope != old.Scope || !want.Current(fresh) || want.Machines[old.Scope.Device].Unlocked {
			return 0, identity.Denied
		}
		// host.guardRefresh already projected authority.device on this transaction.
		if _, err := t.vault.CheckTicket(ctx, tx, want, fresh); err != nil {
			return 0, err
		}
		if err := t.vault.RetireLeases(ctx, tx, old); err != nil {
			return 0, err
		}
		if t.rotate(ctx, tx, old, fresh) != nil || ctx.Err() != nil {
			return 0, identity.Unavailable
		}
		if err := t.vault.Save(ctx, tx, old.Scope, t.version, want); err != nil {
			return 0, err
		}
		t.version++
		current = fresh
		reply["state"] = "pin"
	case access.Timed:
		reply["state"] = "timed"
		reply["locked_until"] = want.State(old.Scope.Device).Attempts.Until.UnixMilli()
	case access.RemoteLocked:
		reply["state"] = "remote"
	default:
		return 0, identity.Denied
	}
	at, err := t.vault.CheckTicket(ctx, tx, want, current)
	if err != nil || at.Before(t.locked.At) || !at.Before(t.grant.Until) || want.State(old.Scope.Device).Block(at) != status {
		return 0, identity.Stale
	}
	reply["server_time"] = at.UnixMilli()
	affected, err := t.control.Finish(ctx, tx, reply)
	if err != nil || affected != 1 {
		return 0, identity.Unavailable
	}
	// CommitLockedRefresh has no separate Require step. Re-read the actual
	// protected state after rotation, receipt finalization and all callbacks.
	reg, version, err := t.vault.Load(ctx, tx, old.Scope)
	if err != nil || version != t.version || !reflect.DeepEqual(reg, want) {
		return 0, identity.Stale
	}
	if err := t.grant.CheckControlReceipt(ctx, tx, t.control.Next()-1); err != nil {
		return 0, err
	}
	end, err := t.vault.CheckTicket(ctx, tx, reg, current)
	gate := reg.State(old.Scope.Device)
	if err != nil || end.Before(at) || !end.Before(t.grant.Until) || gate.Block(end) != status ||
		status == access.Timed && end.UnixMilli() >= gate.Attempts.Until.UnixMilli() || ctx.Err() != nil {
		return 0, identity.Stale
	}
	return affected, nil
}
