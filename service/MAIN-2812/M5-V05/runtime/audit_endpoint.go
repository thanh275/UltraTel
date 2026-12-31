package m5runtime

import (
	"context"
	"crypto"
	"time"
)

// OpenAuditEndpoint is for a separate independent operator process only.
// Provision a distinct authenticated supervisor identity for each role and
// an irrevocably provisioned private directory independent of the business DB.
// Opening an endpoint is not evidence of operational independence.
func OpenAuditEndpoint(ctx context.Context, dir string, pins AuditPins, expected AuditGrant, rights AuditRights, signer crypto.Signer) (AuditPeer, error) {
	if nilChatPort(ctx) || ctx.Err() != nil || rights == nil {
		return nil, unavailable
	}
	deadline, ok := ctx.Deadline()
	if !ok || !deadline.After(time.Now()) {
		return nil, unavailable
	}
	pins, ok = pins.freeze()
	if !ok || pins.key(expected.Phase) == nil || !expected.valid(pins.Environment, expected.Phase, expected.Role) {
		return nil, unavailable
	}
	switch expected.Role {
	case "append":
		if signer != nil {
			return nil, unavailable
		}
	case "read":
		if nilChatPort(signer) {
			return nil, unavailable
		}
	default:
		return nil, unavailable
	}
	bound := func(ctx context.Context) (AuditGrant, error) {
		if ctx == nil || ctx.Err() != nil {
			return AuditGrant{}, unavailable
		}
		g, err := rights(ctx)
		if err != nil || g != expected || !g.valid(pins.Environment, expected.Phase, expected.Role) || ctx.Err() != nil {
			return AuditGrant{}, unavailable
		}
		return g, nil
	}
	if _, err := bound(ctx); err != nil || !deadline.After(time.Now()) {
		return nil, unavailable
	}
	store, err := OpenAuditStore(dir)
	if err != nil {
		return nil, unavailable
	}
	journal, err := NewAuditJournal(ctx, store, pins, bound, signer)
	if err != nil {
		return nil, unavailable
	}
	if g, err := journal.Grant(ctx); err != nil || g != expected || ctx.Err() != nil || !deadline.After(time.Now()) {
		return nil, unavailable
	}
	return journal, nil
}
