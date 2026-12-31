package backup

import (
	"context"
	"reflect"
	"strings"

	s "ultratel.local/chat/snapshot"
)

func peerNil(v any) bool {
	if v == nil {
		return true
	}
	r := reflect.ValueOf(v)
	switch r.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Ptr, reflect.Slice:
		return r.IsNil()
	}
	return false
}

func peerReady(ctx context.Context, zone string, source TrustedAdapter) bool {
	return !peerNil(ctx) && ctx.Done() != nil && ctx.Err() == nil &&
		zone != "" && strings.TrimSpace(zone) == zone && !peerNil(source)
}

// WithPinnedSnapshot holds the pin throughout use. The private peer must
// provision a cancellable context and an authenticated, single-use capture
// grant for the exact zone. The adapter must enforce caller scope and context,
// honor cancellation on every operation and reject replays.
func WithPinnedSnapshot(ctx context.Context, zone string, source TrustedAdapter, allow func(context.Context, string) error, use func(context.Context, s.Manifest) error) error {
	if !peerReady(ctx, zone, source) || allow == nil || use == nil {
		return s.Err
	}
	if allow(ctx, zone) != nil || ctx.Err() != nil {
		return s.Err
	}
	a, err := NewAuthority(zone, source)
	if err != nil || ctx.Err() != nil {
		return s.Err
	}
	manifest, release, err := a.PinSnapshot(zone)
	if release != nil {
		defer release()
	}
	if err != nil || release == nil || ctx.Err() != nil {
		return s.Err
	}
	if use(ctx, manifest) != nil || ctx.Err() != nil {
		return s.Err
	}
	return nil
}

// CheckIsolatedRestore returns only a quarantined plan and never promotes it.
// The private peer must provision a cancellable context and an authenticated,
// single-use isolated restore grant for the exact zone and snapshot ID.
// The adapter must enforce caller scope and context, honor cancellation on
// every operation and reject replays.
func CheckIsolatedRestore(ctx context.Context, zone string, source TrustedAdapter, manifest s.Manifest, actual []s.Item, allow func(context.Context, string, string) error) (s.Plan, error) {
	if !peerReady(ctx, zone, source) || allow == nil || manifest.Validate(zone) != nil || ctx.Err() != nil {
		return s.Plan{}, s.Err
	}
	if allow(ctx, zone, manifest.ID) != nil || ctx.Err() != nil {
		return s.Plan{}, s.Err
	}
	a, err := NewAuthority(zone, source)
	if err != nil || ctx.Err() != nil {
		return s.Plan{}, s.Err
	}
	plan, err := a.Reconcile(manifest, actual)
	if err != nil || ctx.Err() != nil || !plan.Quarantined || plan.Snapshot != manifest.ID {
		return s.Plan{}, s.Err
	}
	head, err := a.Head(zone)
	if err != nil || ctx.Err() != nil || plan.Ledger != head || head < manifest.Ledger {
		return s.Plan{}, s.Err
	}
	return plan, nil
}
