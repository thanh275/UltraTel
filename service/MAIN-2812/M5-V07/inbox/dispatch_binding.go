package inbox

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"database/sql"
	"reflect"
	"sync"
	"time"

	"ultratel.local/chat/internal/admin"
	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
	delivery "ultratel.local/chat/m5delivery"
	r "ultratel.local/chat/m5runtime"
)

// Private supervisor only. Run each blocking loop separately. Stop cancels
// and joins all calls; only the supervisor closes pools, after Stop returns.
type Dispatch interface {
	Policies(context.Context, Cadence, int, Observer) error
	Restrictions(context.Context, Cadence, int, Observer) error
	Recovery(context.Context, Cadence, int, Observer) error
	Wake(context.Context) (string, error)
	Stop()
}

const policySlot, restrictSlot, recoverSlot, wakeSlot = 0, 1, 2, 3

type dispatchBinding struct {
	pump   *Pump
	peer   PolicyReceiver
	take   func(context.Context) (string, devices.Ticket, error)
	budget time.Duration
	mu     sync.Mutex
	wg     sync.WaitGroup
	active [wakeSlot + 1]context.CancelFunc
	closed bool
}

func missingReceiver(x any) bool {
	v := reflect.ValueOf(x)
	switch v.Kind() {
	case reflect.Chan, reflect.Func, reflect.Map, reflect.Pointer, reflect.Slice:
		return v.IsNil()
	}
	return !v.IsValid()
}

// ctx covers setup only. On a fresh A3 signal, take must atomically consume
// that authenticated event once, returning its environment and current ticket.
// No cached ticket, client claims or fallback. All callbacks must honor
// cancellation and must not call Stop synchronously.
func BindDispatch(ctx context.Context, reader, settlement *sql.DB, catalog *r.CatalogTrust,
	pins r.ReceiptPins, notices NoticeReceiver, controls ControlReceiver, peer PolicyReceiver,
	take func(context.Context) (string, devices.Ticket, error), budget time.Duration) (Dispatch, error) {
	if ctx == nil || take == nil || budget <= 0 || missingReceiver(notices) || missingReceiver(controls) || missingReceiver(peer) {
		return nil, c.Invalid
	}
	d := &dispatchBinding{take: take, budget: budget}
	x := &dispatchReceivers{owner: d, env: pins.Environment, control: controls, notice: notices, policy: peer}
	p, err := NewPump(ctx, reader, settlement, catalog, pins, x, x)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	d.pump, d.peer = p, x
	if !d.live(ctx) {
		return nil, c.Unavailable
	}
	return d, nil
}

// Use the same deadline and catalog at callback handoff and at local return.
// These are local checks only; the durable effect remains the receiver's job.
func (d *dispatchBinding) liveLocked(ctx context.Context) bool {
	end, timed := ctx.Deadline()
	return !d.closed && d.pump != nil && d.pump.catalog.WorkerValid(d.pump.relay.Pins.Environment) &&
		ctx.Err() == nil && (!timed || time.Now().Before(end))
}

func (d *dispatchBinding) live(ctx context.Context) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.liveLocked(ctx)
}

// No external callback runs under the dispatch mutex. A stale reply never
// becomes an input to settlement, even if a callback ignores cancellation.
type dispatchReceivers struct {
	owner   *dispatchBinding
	env     string
	control ControlReceiver
	notice  NoticeReceiver
	policy  PolicyReceiver
}

func (x *dispatchReceivers) guarded(ctx context.Context, e admin.Event, call func() (r.Final, []byte, error)) (r.Final, []byte, error) {
	if e.Environment != x.env || !x.owner.live(ctx) {
		return r.Final{}, nil, c.Unavailable
	}
	f, sig, err := call()
	if err != nil || f.Event != e || len(sig) != ed25519.SignatureSize {
		return r.Final{}, nil, c.Unavailable
	}
	sig = bytes.Clone(sig)
	if !x.owner.live(ctx) {
		return r.Final{}, nil, c.Unavailable
	}
	return f, sig, nil
}

func (x *dispatchReceivers) Resolve(ctx context.Context, e admin.Event) (r.Final, []byte, error) {
	return x.guarded(ctx, e, func() (r.Final, []byte, error) { return x.control.Resolve(ctx, e) })
}

func (x *dispatchReceivers) ReconcilePolicy(ctx context.Context, e admin.Event) (r.Final, []byte, error) {
	return x.guarded(ctx, e, func() (r.Final, []byte, error) { return x.policy.ReconcilePolicy(ctx, e) })
}

func (x *dispatchReceivers) ResolveNotice(ctx context.Context, t devices.Ticket, z Stage, p delivery.Projection) (r.Final, []byte, error) {
	return x.guarded(ctx, z.Event, func() (r.Final, []byte, error) { return x.notice.ResolveNotice(ctx, t, z, p) })
}

// periodic calls the observer before it returns to run. Check each handoff,
// including an empty pass. Do not convert an incomplete pass into success.
func (d *dispatchBinding) observe(o Observer) Observer {
	if o == nil {
		return nil
	}
	return func(ctx context.Context, out Observation) error {
		if !d.live(ctx) {
			return c.Unavailable
		}
		if err := o(ctx, out); err != nil {
			return err
		}
		if !d.live(ctx) {
			return c.Unavailable
		}
		return nil
	}
}

func (d *dispatchBinding) run(ctx context.Context, slot int, work func(context.Context) error) (result error) {
	if d == nil || ctx == nil {
		return c.Invalid
	}
	// Wake's timeout covers admission, the entire attempt and the locked
	// decision below. Do not cancel it at the end of the work callback.
	var one context.Context
	var cancel context.CancelFunc
	if slot == wakeSlot {
		one, cancel = context.WithTimeout(ctx, d.budget)
	} else {
		one, cancel = context.WithCancel(ctx)
	}
	d.mu.Lock()
	if d.active[slot] != nil || !d.liveLocked(one) {
		d.mu.Unlock()
		cancel()
		return c.Unavailable
	}
	d.active[slot] = cancel
	d.wg.Add(1)
	d.mu.Unlock()
	defer func() {
		d.mu.Lock()
		// Commit the local return against Stop; never infer a remote rollback.
		if result == nil && !d.liveLocked(one) {
			result = c.Unavailable
		}
		d.active[slot] = nil
		d.mu.Unlock()
		cancel()
		d.wg.Done()
	}()
	if err := one.Err(); err != nil {
		return err
	}
	return work(one)
}

func (d *dispatchBinding) Policies(ctx context.Context, cad Cadence, limit int, o Observer) error {
	return d.run(ctx, policySlot, func(one context.Context) error {
		return d.pump.RunPolicies(one, cad, limit, d.peer, d.observe(o))
	})
}

func (d *dispatchBinding) Restrictions(ctx context.Context, cad Cadence, limit int, o Observer) error {
	return d.run(ctx, restrictSlot, func(one context.Context) error {
		return d.pump.RunRestrictions(one, cad, limit, d.observe(o))
	})
}

func (d *dispatchBinding) Recovery(ctx context.Context, cad Cadence, limit int, o Observer) error {
	return d.run(ctx, recoverSlot, func(one context.Context) error {
		return d.pump.RunRecovery(one, cad, limit, d.observe(o))
	})
}

// One signal, at most one attempt. Only "delivered" with nil error is delivery.
func (d *dispatchBinding) Wake(ctx context.Context) (string, error) {
	var out string
	err := d.run(ctx, wakeSlot, func(one context.Context) error {
		if !d.live(one) {
			return c.Unavailable
		}
		env, t, err := d.take(one)
		if err != nil || !d.live(one) {
			return c.Unavailable
		}
		if env != d.pump.relay.Pins.Environment || !t.Scope.Valid() || t.Session == "" || t.Epoch == 0 ||
			!token.MatchString(t.Scope.Account) || !token.MatchString(t.Scope.Device) {
			return c.Denied
		}
		out, err = d.pump.Wake(one, t)
		if err != nil {
			return err
		}
		if out != "" && out != "failed" && out != "delivered" {
			return c.Stale
		}
		return one.Err()
	})
	if err != nil {
		return "", err
	}
	return out, nil
}

func (d *dispatchBinding) Stop() {
	d.mu.Lock()
	d.closed = true
	active := d.active
	d.mu.Unlock()
	for _, cancel := range active {
		if cancel != nil {
			cancel()
		}
	}
	d.wg.Wait()
	d.mu.Lock()
	d.pump, d.peer, d.take = nil, nil, nil
	d.mu.Unlock()
}
