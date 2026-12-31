package host

import (
	"context"
	"sync"
	"time"
)

// releaseLive follows VerifyRelease with its authenticated UTC sample.
// Trusted callbacks must be bounded and non-reentrant. Only before Acquire
// may roleCurrent be nil. The live issuer must synchronously close original
// upon authority loss. The process caller must independently fence every effect.
func releaseLive(ctx context.Context, m ReleaseManifest, since time.Time, now func() time.Time, original, merged <-chan struct{}, authority func(ReleaseManifest) bool) func(func() bool) bool {
	var mu sync.Mutex
	var failed, acquired bool
	valid := func(t time.Time) bool {
		return !t.IsZero() && t.Location() == time.UTC && t.Unix() >= m.From && t.Unix() < m.Until
	}
	live := func() bool {
		if ctx.Err() != nil || time.Now().UTC().Unix() >= m.Until {
			return false
		}
		select {
		case <-ctx.Done():
			return false
		case <-original:
			return false
		case <-merged:
			return false
		default:
			return true
		}
	}
	check := func() bool {
		if !live() {
			return false
		}
		t := now()
		if !live() || !valid(t) || t.Before(since) {
			return false
		}
		since = t
		return true
	}
	return func(roleCurrent func() bool) (ok bool) {
		mu.Lock()
		defer mu.Unlock()
		defer func() {
			if recover() != nil || !ok {
				failed = true
				ok = false
			}
		}()
		if failed || ownerNil(ctx) || original == nil || merged == nil || now == nil || authority == nil || !valid(since) || (acquired && roleCurrent == nil) {
			return false
		}
		if !check() || !authority(m) || !check() {
			return false
		}
		if roleCurrent == nil {
			return true
		}
		acquired = true
		return roleCurrent() && check() && authority(m) && check()
	}
}
