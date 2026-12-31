package measure

import (
	"context"
	"time"
)

func runEgressClock(ctx context.Context, environment string, metadataDay, day *time.Location, config map[string]slotConfig, grants map[string]frameGrant, budget time.Duration, ticks map[string]<-chan struct{}) error {
	if ctx == nil || ctx.Err() != nil || ctx.Done() == nil || len(ticks) != 14 {
		return Unavailable
	}
	owner := newEgressOwner()
	handles, err := owner.bind(environment, metadataDay, day, config, grants, budget)
	if err != nil {
		owner.close()
		return Unavailable
	}
	defer owner.close()

	type lane struct {
		h  egressHandle
		ch <-chan struct{}
	}
	var lanes [14]lane
	byName := make(map[string]bool, len(handles))
	byChannel := make(map[<-chan struct{}]bool, len(handles))
	for i, h := range handles {
		ch := ticks[h.name]
		if h.name == "" || h.trigger == nil || h.revoke == nil || byName[h.name] ||
			ch == nil || cap(ch) != 0 || byChannel[ch] {
			return Unavailable
		}
		byName[h.name], byChannel[ch] = true, true
		lanes[i] = lane{h: h, ch: ch}
	}
	if ctx.Err() != nil {
		return Unavailable
	}

	// External clocks are independent. Only the owner can cancel a trigger.
	// Revocation at the issuer must accompany cancellation of the session.
	stopped := ctx.Done()
	done := make(chan bool, len(lanes))
	for _, l := range lanes {
		go func(l lane) {
			failed := false
			defer func() {
				l.h.revoke()
				done <- failed
			}()
			for {
				select {
				case <-ctx.Done():
					return
				case _, ok := <-l.ch:
					if !ok {
						failed = true
						return
					}
					if ctx.Err() != nil {
						return
					}
					if l.h.trigger() != nil {
						failed = true
						return
					}
				}
			}
		}(l)
	}

	failed := false
	for left := len(lanes); left > 0; {
		select {
		case <-stopped:
			owner.close()
			stopped = nil
		case bad := <-done:
			left--
			failed = failed || bad
		}
	}
	if failed {
		return Unavailable
	}
	// Clean cancellation is not a delivery or a successful measurement.
	if ctx.Err() == context.DeadlineExceeded {
		return context.DeadlineExceeded
	}
	return context.Canceled
}
