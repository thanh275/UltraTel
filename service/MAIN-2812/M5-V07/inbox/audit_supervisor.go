package inbox

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"database/sql"
	"reflect"
	"sync"
	"time"

	c "ultratel.local/chat/internal/chatcore"
	r "ultratel.local/chat/m5runtime"
)

// AuditLane supplies a dedicated reader pool and independent phase authority.
type AuditLane struct {
	DB             r.AuditDB
	Authority      r.AuditAuthority
	Writer, Reader r.AuditPeer
	Rights         r.AuditRights
}

func nilAuditDependency(dep any) bool {
	if dep == nil {
		return true
	}
	v := reflect.ValueOf(dep)
	switch v.Kind() {
	case reflect.Chan, reflect.Func, reflect.Map, reflect.Ptr, reflect.Slice:
		return v.IsNil()
	}
	return false
}

// RunAuditSupervisor binds all four phases before starting any audit loop.
// Report, authorities, rights providers and peers must honor context cancellation
// and support concurrent calls. Observations describe readback only.
func RunAuditSupervisor(ctx context.Context, cad Cadence, pins r.AuditPins, lanes map[string]AuditLane, limit int, report func(context.Context, string, AuditObservation) error) error {
	phases := [...]string{"command", "control", "notice", "backup"}
	if ctx == nil || ctx.Done() == nil || cad.Delay < time.Second || cad.Budget < time.Second || limit < 1 || limit > 64 || report == nil || len(lanes) != len(phases) {
		return c.Invalid
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	var snapshot [len(phases)]AuditLane
	pools := make(map[*sql.DB]bool, len(phases))
	for i, phase := range phases {
		lane, ok := lanes[phase]
		if !ok || lane.DB.DB == nil || pools[lane.DB.DB] || lane.DB.Environment != pins.Environment || nilAuditDependency(lane.Authority) || nilAuditDependency(lane.Writer) || nilAuditDependency(lane.Reader) || lane.Rights == nil {
			return c.Invalid
		}
		pools[lane.DB.DB] = true
		snapshot[i] = lane
	}
	for _, key := range []*ed25519.PublicKey{&pins.Control, &pins.Notice, &pins.Mac, &pins.CommandPhase, &pins.ControlPhase, &pins.NoticePhase, &pins.BackupPhase, &pins.Journal} {
		*key = bytes.Clone(*key)
	}

	var bindings [len(phases)]*r.AuditBinding
	bindCtx, stop := context.WithTimeout(ctx, cad.Budget)
	for i, phase := range phases {
		lane := snapshot[i]
		binding, err := r.NewAuditBinding(bindCtx, phase, pins, lane.Authority, lane.Writer, lane.Reader, lane.Rights)
		if err != nil || binding == nil || bindCtx.Err() != nil {
			stop()
			if err := ctx.Err(); err != nil {
				return err
			}
			return c.Unavailable
		}
		bindings[i] = binding
	}
	stop()
	if err := ctx.Err(); err != nil {
		return err
	}

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	var wg sync.WaitGroup
	for i, phase := range phases {
		wg.Add(1)
		go func(phase string, binding *r.AuditBinding, db r.AuditDB) {
			defer wg.Done()
			defer cancel()
			_ = RunAudit(runCtx, cad, binding, &db, limit, func(note context.Context, observation AuditObservation) error {
				return report(note, phase, observation)
			})
		}(phase, bindings[i], snapshot[i].DB)
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return err
	}
	return c.Unavailable
}
