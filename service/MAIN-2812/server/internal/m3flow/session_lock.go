package m3flow

import (
	"context"
	"database/sql"

	c "ultratel.local/chat/internal/chatcore"
	d "ultratel.local/chat/internal/devices"
)

// LockSession loads canonical authority and must lock the session, device and
// account generation in the supplied transaction through commit.
type LockSession func(context.Context, *sql.Tx, d.Ticket) (c.Actor, error)

// CheckReplay must revalidate current resource access in the supplied transaction.
type CheckReplay func(context.Context, *sql.Tx, c.Actor, c.Receipt) error

type sessionLock struct {
	load  LockSession
	allow CheckReplay
}

var _ c.M2Access = sessionLock{}

func validSession(a c.Actor) bool {
	t := a.Ticket
	return t.Scope.Valid() && t.Session != "" && t.Epoch > 0 && a.Authorize() == nil
}

func (s sessionLock) LockActor(ctx context.Context, tx *sql.Tx, t d.Ticket) (c.Actor, error) {
	if s.load == nil || s.allow == nil || ctx == nil || ctx.Err() != nil || tx == nil {
		return c.Actor{}, c.Unavailable
	}
	if !t.Scope.Valid() || t.Session == "" || t.Epoch == 0 {
		return c.Actor{}, c.Denied
	}
	a, err := s.load(ctx, tx, t)
	if ctx.Err() != nil {
		return c.Actor{}, c.Unavailable
	}
	if err != nil || a.Ticket != t || !validSession(a) {
		return c.Actor{}, c.Denied
	}
	a.Registry = a.Registry.Copy()
	return a, nil
}

func (s sessionLock) ReplayAllowed(ctx context.Context, tx *sql.Tx, a c.Actor, r c.Receipt) error {
	cmd := r.Command
	if !validSession(a) || cmd.Actor != a.Key() || cmd.ID == "" || cmd.Kind == "" ||
		cmd.Resource == "" || cmd.ContentBinding == "" || r.EventID == "" ||
		r.Subject == "" || r.Revision == 0 || r.At.IsZero() || r.At.After(a.At) {
		return c.Denied
	}
	fresh, err := s.LockActor(ctx, tx, a.Ticket)
	if err != nil {
		return err
	}
	if fresh.At.Before(a.At) {
		return c.Denied
	}
	err = s.allow(ctx, tx, fresh, r)
	if ctx.Err() != nil {
		return c.Unavailable
	}
	if err != nil {
		return c.Denied
	}
	return nil
}
