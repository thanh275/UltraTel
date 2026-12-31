package host

import (
	"context"
	"sync"
	"time"
)

// releaseContext must run after VerifyRelease and before Acquire. The caller
// samples now in UTC and checks the original revocation input before and after
// every effect. Both revocation signals broadcast by close only, never by send.
// The supervisor must terminate the process if the issuer silently loses
// authority. Cleanup joins the watcher without reporting ordinary cancellation
// as revocation.
func releaseContext(parent context.Context, until time.Time, now time.Time, revoked <-chan struct{}) (context.Context, <-chan struct{}, func(), error) {
	if ownerNil(parent) || parent.Err() != nil || revoked == nil || until.IsZero() || now.IsZero() {
		return nil, nil, nil, errLaunch
	}
	select {
	case <-revoked:
		return nil, nil, nil, errLaunch
	default:
	}
	remaining := until.UTC().Sub(now.UTC())
	if remaining <= 0 || remaining > 24*time.Hour {
		return nil, nil, nil, errLaunch
	}
	start := time.Now()
	remaining = min(remaining, time.Until(until.UTC()))
	if remaining <= 0 {
		return nil, nil, nil, errLaunch
	}
	deadline := start.Add(remaining)
	child, cancel := context.WithCancel(parent)
	if child.Err() != nil || time.Until(deadline) <= 0 {
		cancel()
		return nil, nil, nil, errLaunch
	}
	out := make(chan struct{})
	stop := make(chan struct{})
	joined := make(chan struct{})
	timer := time.NewTimer(time.Until(deadline))
	go func() {
		defer close(joined)
		defer timer.Stop()
		defer cancel()
		select {
		case <-revoked:
		case <-timer.C:
		case <-stop:
			select {
			case <-revoked:
			default:
				if time.Until(deadline) > 0 && time.Until(until.UTC()) > 0 {
					return
				}
			}
		}
		close(out)
	}()
	var once sync.Once
	cleanup := func() {
		once.Do(func() { close(stop) })
		<-joined
	}
	return child, out, cleanup, nil
}
