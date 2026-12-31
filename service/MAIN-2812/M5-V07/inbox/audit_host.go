package inbox

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"database/sql"
	"time"

	c "ultratel.local/chat/internal/chatcore"
	r "ultratel.local/chat/m5runtime"
)

// AuditHost belongs to the trusted reconciler supervisor. The provisioner must
// supply independent authenticated remote journal peers and cancel the lifetime
// context immediately on withdrawal of any grant. Never open a local journal.
type AuditHost struct {
	Command, Control, Notice, Backup AuditLane
	Pins                            r.AuditPins
	Cadence                         Cadence
	Limit                           int
	Report                          func(context.Context, string, AuditObservation) error
}

type auditHostPeer struct {
	r.AuditPeer
	grant r.AuditRights
}

func (p auditHostPeer) Grant(ctx context.Context) (r.AuditGrant, error) {
	return p.grant(ctx)
}

// The first call is synchronous during preflight. After successful binding the
// snapshot is immutable and every subsequent call checks the live provider.
func auditHostRights(source r.AuditRights, snapshot *r.AuditGrant) r.AuditRights {
	return func(ctx context.Context) (r.AuditGrant, error) {
		if ctx.Err() != nil {
			return r.AuditGrant{}, c.Unavailable
		}
		g, err := source(ctx)
		if err != nil || ctx.Err() != nil || g.Generation == 0 {
			return r.AuditGrant{}, c.Unavailable
		}
		if snapshot.Generation == 0 {
			*snapshot = g
		} else if *snapshot != g {
			return r.AuditGrant{}, c.Unavailable
		}
		return g, nil
	}
}

// Run blocks until cancellation, grant expiration or supervisor failure.
func (h AuditHost) Run(ctx context.Context) error {
	if ctx == nil || ctx.Done() == nil || h.Cadence.Delay < time.Second || h.Cadence.Delay > time.Hour || h.Cadence.Budget < time.Second || h.Cadence.Budget > time.Minute || h.Limit < 1 || h.Limit > 64 || h.Report == nil {
		return c.Invalid
	}
	until, ok := ctx.Deadline()
	if !ok {
		return c.Invalid
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	phases := [...]string{"command", "control", "notice", "backup"}
	lanes := map[string]AuditLane{
		"command": h.Command,
		"control": h.Control,
		"notice":  h.Notice,
		"backup":  h.Backup,
	}
	pools := make(map[*sql.DB]bool, len(phases))
	for _, phase := range phases {
		lane := lanes[phase]
		if lane.DB.DB == nil || pools[lane.DB.DB] || lane.DB.Environment != h.Pins.Environment || nilAuditDependency(lane.Authority) || nilAuditDependency(lane.Writer) || nilAuditDependency(lane.Reader) || lane.Rights == nil {
			return c.Invalid
		}
		pools[lane.DB.DB] = true
	}
	pins := h.Pins
	for _, key := range []*ed25519.PublicKey{&pins.Control, &pins.Notice, &pins.Mac, &pins.CommandPhase, &pins.ControlPhase, &pins.NoticePhase, &pins.BackupPhase, &pins.Journal} {
		*key = bytes.Clone(*key)
	}

	check, stop := context.WithTimeout(ctx, h.Cadence.Budget)
	defer stop()
	roles := make(map[string]string)
	for _, phase := range phases {
		lane := lanes[phase]
		var grants [3]r.AuditGrant
		lane.Rights = auditHostRights(lane.Rights, &grants[0])
		lane.Writer = auditHostPeer{lane.Writer, auditHostRights(lane.Writer.Grant, &grants[1])}
		lane.Reader = auditHostPeer{lane.Reader, auditHostRights(lane.Reader.Grant, &grants[2])}
		binding, err := r.NewAuditBinding(check, phase, pins, lane.Authority, lane.Writer, lane.Reader, lane.Rights)
		if err != nil || binding == nil || check.Err() != nil {
			if err := ctx.Err(); err != nil {
				return err
			}
			return c.Unavailable
		}
		for _, grant := range grants {
			if role, seen := roles[grant.Principal]; seen && role != grant.Role {
				return c.Unavailable
			}
			roles[grant.Principal] = grant.Role
			if grant.Until.Before(until) {
				until = grant.Until
			}
		}
		lanes[phase] = lane
	}
	stop()
	run, cancel := context.WithDeadline(ctx, until)
	defer cancel()
	return RunAuditSupervisor(run, h.Cadence, pins, lanes, h.Limit, h.Report)
}
