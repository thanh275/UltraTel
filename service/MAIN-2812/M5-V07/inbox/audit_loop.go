package inbox

import (
	"context"
	c "ultratel.local/chat/internal/chatcore"
	r "ultratel.local/chat/m5runtime"
)

// RunAudit is a separate supervisor lane. Each binding represents one phase.
// Its counts are readback observations, never deliveries, backup success or an
// acceptance certificate. Restart at the head after the tail or a restart.
type AuditObservation struct {
	Sweep      r.AuditSweep
	Incomplete bool
}
type AuditObserver func(context.Context, AuditObservation) error

func RunAudit(ctx context.Context, cad Cadence, binding *r.AuditBinding, source r.AuditSource, limit int, observe AuditObserver) error {
	if ctx == nil || binding == nil || source == nil || observe == nil || limit < 1 || limit > 64 {
		return c.Invalid
	}
	var cursor r.AuditPage
	var sweep r.AuditSweep
	report := func(ctx context.Context, v Observation) error {
		return observe(ctx, AuditObservation{Sweep: sweep, Incomplete: v.Incomplete})
	}
	return periodic(ctx, cad, report, func(one context.Context) (Observation, error) {
		current, err := binding.Sweep(one, source, cursor, limit)
		if err == nil || current.Selected > 0 {
			cursor = current.Next
		}
		sweep = current
		return Observation{Lane: "independent-audit"}, err
	})
}
