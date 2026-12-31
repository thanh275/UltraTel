package m3flow

import (
	"context"
	"database/sql"
	"maps"
	"slices"

	"ultratel.local/chat/internal/alerts"
	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
)

func (b *accountRun) registry(ctx context.Context, tx *sql.Tx, a c.Actor, exact bool) (devices.Registry, uint64, error) {
	if err := b.check(ctx, tx, a); err != nil {
		return devices.Registry{}, 0, err
	}
	v, n, err := b.Registry.Load(ctx, tx, a.Ticket.Scope)
	if err != nil {
		return devices.Registry{}, 0, deviceActionError(err)
	}
	if n == 0 || !matchesDeviceProjection(a.Registry, v, a.Ticket) || !v.Authorize(a.Ticket, a.At) ||
		exact && (v.Owner != a.Registry.Owner || v.EraseSet != a.Registry.EraseSet || !maps.Equal(v.Machines, a.Registry.Machines)) ||
		b.check(ctx, tx, a) != nil {
		return devices.Registry{}, 0, c.Stale
	}
	return v, n, nil
}

func (s *PrivateAccount) LockRegistry(ctx context.Context, tx *sql.Tx, a c.Actor) (devices.Registry, error) {
	if s == nil {
		return devices.Registry{}, c.Unavailable
	}
	v, _, err := s.run.Load().registry(ctx, tx, a, false)
	return v, err
}

func accountTicket(v devices.Registry, id string) devices.Ticket {
	m := v.Machines[id]
	return devices.Ticket{Scope: v.Scope(id), Session: m.Session, Epoch: m.Epoch}
}

// Load exact registrations including locked devices. Using the interactive
// TargetRows.Target here would discard the very sessions being retired.
// Bind by the same ticket digest as TargetRows, never by a supplied handle.
func accountTargets(ctx context.Context, tx *sql.Tx, v devices.Registry) (map[string]alerts.Target, error) {
	const q = `SELECT revision,platform,environment,handle FROM m2.alert_targets WHERE ticket_digest=$1 FOR UPDATE`
	targets := make(map[string]alerts.Target)
	for _, id := range slices.Sorted(maps.Keys(v.Machines)) {
		m := v.Machines[id]
		if m.Session == "" || m.Revoked {
			continue
		}
		t := accountTicket(v, id)
		if !v.Current(t) {
			return nil, c.Stale
		}
		row := alerts.Target{Ticket: t}
		err := tx.QueryRowContext(ctx, q, privateHash(t)).Scan(&row.Revision, &row.Platform, &row.Environment, &row.Handle)
		if err == sql.ErrNoRows {
			continue
		}
		if err != nil || row.Platform != string(m.Info.Platform) || row.Environment != "staging" || row.Revision == 0 {
			return nil, c.Stale
		}
		targets[id] = row
	}
	return targets, nil
}

func targetDomain(k c.Key, n uint64) []any {
	return []any{"authority.private_target.v1", "staging", k, n}
}

// Device actions have their own encrypted projection. A PIN/login can
// advance the registry independently. Compare against the last completed
// device action, then merge only newer registrations of the same ticket.
func (b *accountRun) lockProjection(ctx context.Context, tx *sql.Tx, k c.Key, version uint64, registry devices.Registry, current map[string]alerts.Target) (uint64, error) {
	var expected uint64
	const prior = `SELECT coalesce(max(locked)+1,0) FROM authority.private_device_turn
 WHERE environment='staging' AND account_id=$1 AND generation=$2 AND events IS NOT NULL`
	if tx.QueryRowContext(ctx, prior, k.ID, k.Generation).Scan(&expected) != nil || expected > version {
		return 0, c.Stale
	}
	var sealed []byte
	var revision uint64
	const q = `SELECT revision,sealed FROM authority.private_target
 WHERE environment='staging' AND account_id=$1 AND generation=$2 FOR UPDATE`
	err := tx.QueryRowContext(ctx, q, k.ID, k.Generation).Scan(&revision, &sealed)
	if err == sql.ErrNoRows && expected == 0 {
		return 0, nil
	}
	if err != nil || revision != expected || revision == 0 {
		return 0, c.Stale
	}
	var prev map[string]alerts.Target
	if accountOpen(ctx, b.Registry.Open, targetDomain(k, revision), sealed, &prev) != nil || prev == nil {
		return 0, c.Stale
	}
	for id, old := range prev {
		scope := old.Ticket.Scope
		if scope.Device != id || scope.Account != k.ID || scope.Generation != k.Generation || !scope.Valid() ||
			old.Environment != "staging" || old.Ticket.Session == "" || old.Revision == 0 {
			return 0, c.Stale
		}
		if registry.Current(old.Ticket) {
			now, ok := current[id]
			if !ok || now.Ticket != old.Ticket || now.Revision < old.Revision || now.Revision == old.Revision && now != old {
				return 0, c.Stale
			}
		}
	}
	return revision, nil
}

func (b *accountRun) saveProjection(ctx context.Context, tx *sql.Tx, k c.Key, expected, revision uint64, next map[string]alerts.Target) error {
	if expected >= revision || next == nil {
		return c.Stale
	}
	sealed, err := accountSeal(ctx, b.Registry.Seal, b.Registry.Open, targetDomain(k, revision), next)
	if err != nil {
		return err
	}
	if expected == 0 {
		const insert = `INSERT INTO authority.private_target(environment,account_id,generation,revision,sealed)
   VALUES('staging',$1,$2,$3,$4)`
		return privateWrite(ctx, tx, insert, k.ID, k.Generation, revision, sealed)
	}
	const update = `UPDATE authority.private_target SET revision=$3,sealed=$4
  WHERE environment='staging' AND account_id=$1 AND generation=$2 AND revision=$5`
	return privateWrite(ctx, tx, update, k.ID, k.Generation, revision, sealed, expected)
}

// The authenticated action can have retired a previous ticket. Check its
// exact blank registration against that old ticket and independently reopen
// the new registry and the separate target projection written in this turn.
func (b *accountRun) checkDeviceWrite(ctx context.Context, tx *sql.Tx, a c.Actor, revision uint64, want devices.Registry, targets map[string]alerts.Target) error {
	const q = `SELECT sealed FROM authority.private_target
 WHERE environment='staging' AND account_id=$1 AND generation=$2 AND revision=$3
 AND xmin=pg_current_xact_id()::xid FOR UPDATE`
	k := a.Key()
	var sealed []byte
	var saved map[string]alerts.Target
	if tx.QueryRowContext(ctx, q, k.ID, k.Generation, revision).Scan(&sealed) != nil ||
		accountOpen(ctx, b.Registry.Open, targetDomain(k, revision), sealed, &saved) != nil ||
		saved == nil || !maps.Equal(saved, targets) {
		return c.Stale
	}
	v, n, err := b.Registry.Load(ctx, tx, a.Ticket.Scope)
	if err != nil || n != revision || v.Owner != want.Owner || v.EraseSet != want.EraseSet || !maps.Equal(v.Machines, want.Machines) {
		return c.Stale
	}
	current, err := accountTargets(ctx, tx, a.Registry)
	if err != nil || !maps.Equal(current, targets) || !b.alive(ctx, &a.Ticket) {
		return c.Stale
	}
	return nil
}

func accountDevices(v devices.Registry) int {
	count := 0
	for _, m := range v.Machines {
		if !m.Revoked && m.Session != "" {
			count++
		}
	}
	return count
}

// GuardDevices projects authority.device immediately after SaveDevices.
// The deferred finish trigger checks the final D1 count against that exact
// projection. No route can observe the intermediate device count.
func saveAccountCount(ctx context.Context, tx *sql.Tx, prev, next devices.Registry) error {
	var version uint64
	k := prev.Owner
	const lock = `SELECT version FROM d1.accounts WHERE id=$1 AND generation=$2 AND status='active'
 AND devices=$3 AND version BETWEEN 1 AND 9007199254740990 FOR UPDATE`
	if tx.QueryRowContext(ctx, lock, k.ID, k.Generation, accountDevices(prev)).Scan(&version) != nil {
		return c.Stale
	}
	if maps.Equal(prev.Machines, next.Machines) {
		return nil
	}
	const save = `UPDATE d1.accounts SET devices=$3,version=version+1
 WHERE id=$1 AND generation=$2 AND status='active' AND version=$4 AND devices=$5`
	return privateWrite(ctx, tx, save, k.ID, k.Generation, accountDevices(next), version, accountDevices(prev))
}
