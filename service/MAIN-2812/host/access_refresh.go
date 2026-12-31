package host

import (
	"context"
	"database/sql"
	"reflect"
	"sync/atomic"
	"time"

	"ultratel.local/chat/internal/access"
	"ultratel.local/chat/internal/devices"
	"ultratel.local/chat/internal/identity"
	inbox "ultratel.local/chat/m5inbox"
)

type refreshGuard struct {
	env, key string
	rows     devices.RefreshRows
	live     func(context.Context) bool
	phase    atomic.Uint32
	tx       *sql.Tx
	locked   devices.LockedRefresh
}

const (
	refreshInitial uint32 = iota
	refreshLocking
	refreshReady
	refreshDone
)

func guardRefresh(env, key string, rows devices.RefreshRows, live func(context.Context) bool) (devices.RefreshRows, error) {
	_, wrapped := rows.(*refreshGuard)
	if !originEnvironment.MatchString(env) || ownerNil(rows) || wrapped || live == nil || len(key) == 0 || len(key) > 256 {
		return nil, identity.Unavailable
	}
	for i := 0; i < len(key); i++ {
		if key[i] < 0x21 || key[i] > 0x7e || key[i] == ',' {
			return nil, identity.Unavailable
		}
	}
	return &refreshGuard{env: env, key: key, rows: rows, live: live}, nil
}

func (g *refreshGuard) refreshLive(ctx context.Context) bool {
	return !ownerNil(ctx) && ctx.Err() == nil && g.live(ctx) && ctx.Err() == nil
}

func (g *refreshGuard) LockRefresh(ctx context.Context, tx *sql.Tx, key string) (devices.LockedRefresh, error) {
	if g == nil || !g.phase.CompareAndSwap(refreshInitial, refreshLocking) || tx == nil || key != g.key || !g.refreshLive(ctx) {
		return devices.LockedRefresh{}, identity.Unavailable
	}
	locked, err := g.rows.LockRefresh(ctx, tx, key)
	if !g.refreshLive(ctx) || err != nil || locked.Registry.Machines == nil || !locked.Registry.Current(locked.Current) ||
		locked.Revision == 0 || locked.At.IsZero() || locked.Registry.Machines[locked.Current.Scope.Device].Revision != locked.Revision {
		return devices.LockedRefresh{}, identity.Unavailable
	}
	g.tx = tx
	g.locked = locked
	g.locked.Registry = locked.Registry.Copy()
	locked.Registry = g.locked.Registry.Copy()
	if !g.phase.CompareAndSwap(refreshLocking, refreshReady) {
		return devices.LockedRefresh{}, identity.Unavailable
	}
	return locked, nil
}

func (g *refreshGuard) SaveRefresh(ctx context.Context, tx *sql.Tx, key string, old devices.Ticket, next devices.Registry, fresh devices.Ticket, status access.Status) (int64, error) {
	if g == nil || g.phase.Swap(refreshDone) != refreshReady || tx == nil || tx != g.tx || key != g.key || old != g.locked.Current || !g.refreshLive(ctx) {
		return 0, identity.Unavailable
	}
	before := g.locked.Registry
	after := before.Copy()
	want, result, err := after.RefreshLocked(old.Scope, old.Session, g.locked.Revision, g.locked.At)
	if err != nil || result != status || want != fresh || !reflect.DeepEqual(after, next) {
		return 0, identity.Unavailable
	}
	switch status {
	case access.Open:
		d := before.Machines[old.Scope.Device]
		if old.Epoch == ^uint64(0) || fresh.Epoch != old.Epoch+1 || fresh.Scope != old.Scope || fresh.Session != old.Session || !after.Current(fresh) {
			return 0, identity.Unavailable
		}
		d.Epoch++
		d.Unlocked = false
		if after.Machines[old.Scope.Device] != d {
			return 0, identity.Unavailable
		}
	case access.Timed, access.RemoteLocked:
		if fresh != (devices.Ticket{}) || !reflect.DeepEqual(before, after) {
			return 0, identity.Unavailable
		}
	default:
		return 0, identity.Unavailable
	}
	if !g.refreshLive(ctx) {
		return 0, identity.Unavailable
	}
	err = inbox.ProjectAccess(ctx, tx, g.env, old.Scope, before, after, fresh, time.Time{})
	if !g.refreshLive(ctx) || err != nil {
		return 0, identity.Unavailable
	}
	affected, err := g.rows.SaveRefresh(ctx, tx, key, old, after, fresh, status)
	if !g.refreshLive(ctx) || err != nil || affected != 1 {
		return 0, identity.Unavailable
	}
	return 1, nil
}
