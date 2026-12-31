package m3flow

import (
	"context"
	"database/sql"
	"strings"
	"time"

	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/chatflow"
	"ultratel.local/chat/internal/devices"
)

type ReferenceLease struct {
	Envelope  c.Sealed
	Ticket    devices.Ticket
	Until     time.Time
	CheckedAt time.Time
	Revoked   bool
}

// LockReference must hold the reference lock through caller commit and return
// the canonical ticket, fresh revocation state and trusted DB time after locking.
type LockReference func(context.Context, *sql.Tx, c.Actor, string, string, string) (ReferenceLease, error)

type RefRows struct {
	Ctx    context.Context
	Tx     *sql.Tx
	Lookup LockReference
}

var _ chatflow.EnvelopeSource = RefRows{}

func (r RefRows) Envelope(a c.Actor, room, purpose, ref string) (c.Sealed, error) {
	if r.Ctx == nil || r.Ctx.Err() != nil || r.Tx == nil || r.Lookup == nil {
		return c.Sealed{}, c.Unavailable
	}
	if !validSession(a) || strings.TrimSpace(room) == "" || strings.TrimSpace(ref) == "" {
		return c.Sealed{}, c.Denied
	}
	switch purpose {
	case "message", "quote", "draft_text", "alias":
	default:
		return c.Sealed{}, c.Denied
	}
	a.Registry = a.Registry.Copy()
	lease, err := r.Lookup(r.Ctx, r.Tx, a, room, purpose, ref)
	if r.Ctx.Err() != nil {
		return c.Sealed{}, c.Unavailable
	}
	if err != nil || lease.Ticket != a.Ticket || lease.Revoked ||
		lease.CheckedAt.IsZero() || lease.CheckedAt.Before(a.At) ||
		lease.Until.IsZero() || !lease.Until.After(lease.CheckedAt) ||
		lease.Envelope.Ref != ref || !lease.Envelope.Bound(a.Key(), room, purpose) {
		return c.Sealed{}, c.Denied
	}
	return lease.Envelope, nil
}
