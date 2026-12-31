// N1: M5-V21/measure/egress_owner.go
package measure

import (
	"context"
	"sync"
	"time"
)

// Only the CH supervisor owns this pointer. Never copy or reset it.
type egressOwner struct {
	mu        sync.Mutex
	self      *egressOwner
	started   bool
	closed    bool
	e         *egress
	withdrawn map[string]bool
}

// A handle is a detached value. Copies share the same attempt gate.
type egressHandle struct {
	name    string
	trigger func() error
	revoke  func()
}

type egressHandles [14]egressHandle

func newEgressOwner() *egressOwner {
	o := &egressOwner{withdrawn: make(map[string]bool, 14)}
	o.self = o
	return o
}

// Provision once, including on failure. Inputs belong to the provisioner
// and must remain stable until newEgress has finished binding them.
func (o *egressOwner) bind(environment string, metadataDay, day *time.Location,
	config map[string]slotConfig, grants map[string]frameGrant,
	budget time.Duration) (egressHandles, error) {
	if o == nil || o.self != o {
		return egressHandles{}, Unavailable
	}
	o.mu.Lock()
	if o.started || o.closed {
		o.mu.Unlock()
		return egressHandles{}, Unavailable
	}
	o.started = true
	o.mu.Unlock()

	e, err := newEgress(environment, metadataDay, day, config, grants, budget)
	if err != nil || e == nil {
		o.close()
		return egressHandles{}, Unavailable
	}

	var handles egressHandles
	i := 0
	for name, lane := range e.lanes {
		handles[i] = o.handle(e, name, lane)
		i++
	}

	// Publish only the validated instance. Withdrawals before publication
	// are applied before any handle can escape.
	var pending [14]string
	n := 0
	o.mu.Lock()
	if o.closed {
		o.mu.Unlock()
		for name := range e.lanes {
			e.revoke(name)
		}
		return egressHandles{}, Unavailable
	}
	o.e = e
	for name := range e.lanes {
		if o.withdrawn[name] {
			pending[n] = name
			n++
		}
	}
	o.mu.Unlock()

	for _, name := range pending[:n] {
		e.revoke(name)
	}

	o.mu.Lock()
	closed := o.closed
	o.mu.Unlock()
	if closed {
		return egressHandles{}, Unavailable
	}
	return handles, nil
}

// Bind exclusively from the private, validated F0 instance.
// The scheduler supplies neither a selector nor a source context.
func (o *egressOwner) handle(e *egress, name string, lane *egressLane) egressHandle {
	generation := lane.grant.generation
	var attempt sync.Mutex

	current := func() bool {
		o.mu.Lock()
		defer o.mu.Unlock()
		return !o.closed && o.e == e && !o.withdrawn[name] &&
			e.lanes[name] == lane && lane.grant.generation == generation
	}

	trigger := func() error {
		if !attempt.TryLock() {
			return Unavailable
		}
		defer attempt.Unlock()

		if !current() || !lane.grant.live() {
			return Unavailable
		}
		// F0 derives the deadline from the budget and grant expiry.
		// No scheduler values, cancellation causes or credentials cross.
		if e.dispatch(context.Background(), name) != nil {
			return Unavailable
		}

		lane.mu.Lock()
		valid := !lane.revoked && lane.grant.generation == generation &&
			lane.grant.live()
		lane.mu.Unlock()
		if !valid || !current() || !lane.grant.live() {
			return Unavailable
		}
		return nil
	}

	return egressHandle{
		name:    name,
		trigger: trigger,
		revoke:  func() { o.withdraw(name) },
	}
}

// Supervisor-only withdrawal, including before or during bind.
// A scheduler receives only the fixed, argument-free closure above.
func (o *egressOwner) withdraw(name string) {
	if o == nil || o.self != o {
		return
	}
	switch name {
	case "online", "messagesToday", "connections", "alerts",
		"cpu", "ram", "disk", "bandwidth",
		"chat", "calls", "database", "r2", "sms", "email":
	default:
		return
	}

	o.mu.Lock()
	o.withdrawn[name] = true
	e := o.e
	o.mu.Unlock()

	if e != nil {
		e.revoke(name)
	}
}

// Closing is terminal. Never acquire an attempt gate or wait for a sender.
// A concurrent bind owns withdrawal of its unpublished instance.
func (o *egressOwner) close() {
	if o == nil || o.self != o {
		return
	}
	o.mu.Lock()
	o.closed = true
	e := o.e
	o.mu.Unlock()

	if e != nil {
		for name := range e.lanes {
			e.revoke(name)
		}
	}
}
