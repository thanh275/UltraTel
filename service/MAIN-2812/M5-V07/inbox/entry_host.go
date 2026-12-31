package inbox

import (
	"context"
	"strings"

	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/m3flow"
	r "ultratel.local/chat/m5runtime"
)

// NewEntryHost binds the supervisor's enrollment writer to authenticated registration only.
func NewEntryHost(h r.ChatHost, environment string, source m3flow.EntryRoutes, enrollment EnrollmentWriter) (*r.ChatHost, error) {
	if !token.MatchString(environment) || enrollment.Environment != environment ||
		h.PolicyDB == nil || h.ChatDB == nil || h.PolicyDB == h.ChatDB || enrollment.Primary != h.ChatDB ||
		missingReceiver(enrollment.Trust) || missingReceiver(enrollment.Authority) || missingReceiver(enrollment.Store) ||
		source.Admit == nil || h.Services.Entry.Admit != nil || h.Catalog == nil ||
		h.Consume == nil || h.Load == nil || h.Replay == nil || h.Open == nil || h.Verify == nil ||
		h.Services.Gateway == nil || strings.TrimSpace(h.Services.Zone) == "" || missingReceiver(h.Services.Lock) ||
		missingReceiver(h.Services.ObjectHost) || missingReceiver(h.Services.CallRows) || missingReceiver(h.Services.Adapter) ||
		missingReceiver(h.Services.Resolver) || missingReceiver(h.Services.CallHost) || missingReceiver(h.TLS.PrivateKey) {
		return nil, c.Unavailable
	}
	channel, err := r.PolicyChannel(h.PolicyDB, h.OwnerOrigin, h.PublicOrigin, h.Catalog)
	if err != nil || channel.Service.Environment != environment {
		return nil, c.Unavailable
	}
	h.Services.Entry = m3flow.EntryRoutes{Admit: func(ctx context.Context, env string, evidence m3flow.EntryEvidence) (m3flow.EntryLease, error) {
		var zero m3flow.EntryLease
		if missingReceiver(ctx) || ctx.Err() != nil {
			return zero, c.Unavailable
		}
		if env != environment || evidence.Operation == "" || evidence.Key == "" {
			return zero, c.Denied
		}
		lease, err := source.Admit(ctx, env, evidence)
		handoff := false
		defer func() {
			if !handoff && lease.Release != nil {
				lease.Release()
			}
		}()
		if err != nil {
			return zero, err
		}
		if ctx.Err() != nil || lease.Release == nil || lease.Current == nil {
			return zero, c.Unavailable
		}
		if lease.Operation != evidence.Operation || lease.Key != evidence.Key {
			return zero, c.Denied
		}
		if evidence.Operation == "restart" || evidence.Operation == "restartAccount" {
			if lease.Restart == nil || lease.Commands != nil || lease.Read != nil {
				return zero, c.Unavailable
			}
			if evidence.Operation == "restartAccount" && lease.Restart.Dispatch != nil {
				bound, err := bindRestartQuota(*lease.Restart, h.ChatDB, environment, evidence.Key)
				if err != nil {
					return zero, err
				}
				lease.Restart = bound
			}
		} else {
			if lease.Commands == nil || lease.Restart != nil || lease.Read == nil {
				return zero, c.Unavailable
			}
			if lease.Commands.Operation != evidence.Operation || lease.Commands.Key != evidence.Key {
				return zero, c.Denied
			}
			if evidence.Operation == "register" {
				commands := *lease.Commands
				if commands.Enrollment != nil {
					return zero, c.Denied
				}
				commands.Enrollment = enrollment
				lease.Commands = &commands
			}
		}
		if ctx.Err() != nil || !lease.Current() || ctx.Err() != nil {
			return zero, c.Unavailable
		}
		handoff = true
		return lease, nil
	}}
	return r.NewChatHost(h)
}
