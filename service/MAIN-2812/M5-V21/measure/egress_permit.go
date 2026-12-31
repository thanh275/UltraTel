package measure

import (
	"bytes"
	"context"
	"time"

	"ultratel.local/chat/internal/metricwire"
)

type egressPermit struct {
	pin        metricwire.Pin
	generation uint64
	check      func(context.Context, metricwire.Pin, uint64, operation) error
}

type permitContext struct {
	ctx context.Context
}

func (c permitContext) Deadline() (time.Time, bool) { return c.ctx.Deadline() }
func (c permitContext) Done() <-chan struct{}       { return c.ctx.Done() }
func (c permitContext) Value(any) any               { return nil }

func (c permitContext) Err() error {
	switch c.ctx.Err() {
	case nil:
		return nil
	case context.DeadlineExceeded:
		return context.DeadlineExceeded
	default:
		return context.Canceled
	}
}

// The issuer must enforce authority at the operation itself and revoke
// the session on lifetime cancellation. A precheck cannot ensure either.
func bindEgressPermit(lifetime context.Context, a egressPermit, g frameGrant) permission {
	a.pin.Key = bytes.Clone(a.pin.Key)
	g.pin.Key = bytes.Clone(g.pin.Key)

	return func(ctx context.Context, pin metricwire.Pin, op operation) error {
		switch op {
		case readSlot, signSlot, submitSlot:
		default:
			return Unavailable
		}
		if ctx == nil || lifetime.Err() != nil || ctx.Err() != nil ||
			!sameEgressPin(pin, a.pin) || !g.live() {
			return Unavailable
		}

		p := a.pin
		p.Key = bytes.Clone(p.Key)
		err := a.check(permitContext{ctx: ctx}, p, a.generation, op)
		if err != nil || lifetime.Err() != nil || ctx.Err() != nil || !g.live() {
			return Unavailable
		}
		return nil
	}
}

// The provisioner supplies independent authorities and keeps all inputs
// stable during binding. No authority is derived from a frame grant.
func runPermittedEgressClock(ctx context.Context, environment string,
	metadataDay, day *time.Location, config map[string]slotConfig,
	grants map[string]frameGrant, permits map[string]egressPermit,
	budget time.Duration, ticks map[string]<-chan struct{}) error {
	if ctx == nil || ctx.Err() != nil || ctx.Done() == nil ||
		len(config) != 14 || len(grants) != 14 || len(permits) != 14 {
		return Unavailable
	}

	bound := make(map[string]slotConfig, 14)
	for name, cfg := range config {
		g, hasGrant := grants[name]
		a, hasPermit := permits[name]
		if !hasGrant || !hasPermit || cfg.submit != nil || cfg.permit != nil ||
			cfg.pin.Name != name || cfg.pin.Environment != environment ||
			a.check == nil || a.generation == 0 || a.generation != g.generation ||
			!sameEgressPin(cfg.pin, a.pin) || !sameEgressPin(cfg.pin, g.pin) ||
			!g.live() {
			return Unavailable
		}
		cfg.pin.Key = bytes.Clone(cfg.pin.Key)
		cfg.permit = bindEgressPermit(ctx, a, g)
		bound[name] = cfg
	}

	return runEgressClock(ctx, environment, metadataDay, day, bound, grants, budget, ticks)
}
