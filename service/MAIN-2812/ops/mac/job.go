package mac

import (
	"context"
	"reflect"
	"strings"

	s "ultratel.local/chat/snapshot"
)

func jobNil(x interface{}) bool {
	if x == nil {
		return true
	}
	v := reflect.ValueOf(x)
	switch v.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Ptr, reflect.Slice:
		return v.IsNil()
	}
	return false
}

func validJob(ctx context.Context, p Policy) bool {
	return !jobNil(ctx) && ctx.Done() != nil && ctx.Err() == nil &&
		p.Zone != "" && strings.TrimSpace(p.Zone) == p.Zone &&
		p.Every > 0 && p.Retention > 0
}

// Provision each adapter for this authenticated peer and job context only.
// Keep the remote Authority separate from local capture. Adapters must
// independently stop work on cancellation or disconnect, release resources,
// and deduplicate durable receipts by zone and snapshot. Reconcile uncertain
// outcomes before admitting another job. These functions never retry or ack.
//
// RunBackupJob requires authorize to atomically consume one fresh grant for
// the authenticated peer, exact policy and manual bit, without issuing one.
func RunBackupJob(ctx context.Context, p Policy, manual bool, h CycleEnvironment, store CycleStore, v Vault, a Authority, authorize func(context.Context, Policy, bool) error) (Status, int, error) {
	if !validJob(ctx, p) || jobNil(h) || jobNil(store) || jobNil(v) || jobNil(a) || authorize == nil {
		return Status{}, 0, s.Err
	}
	if ctx.Err() != nil || authorize(ctx, p, manual) != nil || ctx.Err() != nil {
		return Status{}, 0, s.Err
	}
	state, count, err := RunProtectedCycle(p, manual, h, store, v, a)
	if err != nil || ctx.Err() != nil {
		return Status{}, 0, s.Err
	}
	return state, count, nil
}

// RunRestoreJob requires authorize to atomically consume one fresh grant for
// the authenticated peer, exact policy, snapshot ID and isolated target.
// It must never issue a grant. The restored snapshot remains quarantined.
func RunRestoreJob(ctx context.Context, p Policy, m s.Manifest, target string, v IsolatedTarget, a Authority, authorize func(context.Context, Policy, string, string) error) (s.Plan, error) {
	if !validJob(ctx, p) || jobNil(v) || jobNil(a) || authorize == nil ||
		target == "" || strings.TrimSpace(target) != target || target == p.Zone ||
		m.Validate(p.Zone) != nil || ctx.Err() != nil || !v.Isolated(p.Zone, target) {
		return s.Plan{}, s.Err
	}
	if ctx.Err() != nil || authorize(ctx, p, m.ID, target) != nil || ctx.Err() != nil {
		return s.Plan{}, s.Err
	}
	plan, err := RestoreProtected(p, m, target, v, a)
	if err != nil || ctx.Err() != nil || !plan.Quarantined || plan.Snapshot != m.ID {
		return s.Plan{}, s.Err
	}
	return plan, nil
}
