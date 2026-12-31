package host

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"sync"
	"sync/atomic"
	"time"
)

// SignedProvision freezes the signing key and provisions one release at most.
// The authenticated provider must use exclusive revocable handles, honor the
// context and recheck authority at every effect through shutdown. It must close
// Revoked synchronously on authority loss. Callbacks must be bounded and
// non-reentrant, and Now must return UTC. Acquire must copy retained bytes,
// return Close on partial failure and release any unreturned resources itself.
func SignedProvision(s SignedSource) Provision {
	if len(s.Pins.Key) != ed25519.PublicKeySize {
		return func(context.Context) (Deployment, error) {
			return Deployment{}, errLaunch
		}
	}
	s.Pins.Key = bytes.Clone(s.Pins.Key)
	var used atomic.Bool
	return func(parent context.Context) (Deployment, error) {
		if !used.CompareAndSwap(false, true) || s.Current == nil || s.Acquire == nil {
			return Deployment{}, errLaunch
		}
		m, delivered, verified, err := s.verifiedInput(parent)
		if err != nil {
			return Deployment{}, errLaunch
		}
		defer delivered.Clear()
		child, signal, stop, err := releaseContext(parent, time.Unix(m.Until, 0).UTC(), verified, s.Revoked)
		if err != nil {
			return Deployment{}, errLaunch
		}

		owns := true
		var closeRole func()
		var once sync.Once
		release := func() {
			once.Do(func() {
				stop()
				if closeRole != nil {
					closeRole()
				}
			})
		}
		defer func() {
			if owns {
				release()
			}
		}()

		gate := releaseLive(child, m, verified, s.Now, s.Revoked, signal, s.Current)
		if !gate(nil) {
			return Deployment{}, errLaunch
		}
		d, err := s.Acquire(child, m, delivered.Inputs, delivered.Catalog)
		closeRole = d.Close
		if err != nil || d.Current == nil || !gate(d.Current) || !bindsRelease(m, d, s.Revoked) {
			return Deployment{}, errLaunch
		}

		roleCurrent := d.Current
		d.Current = func() bool { return gate(roleCurrent) }
		if d.Chat != nil {
			chat := *d.Chat
			chat.Process.Revoked = signal
			d.Chat = &chat
		}
		d.Revoked = signal
		d.Close = release
		if !d.Current() {
			return Deployment{}, errLaunch
		}
		owns = false
		return d, nil
	}
}
