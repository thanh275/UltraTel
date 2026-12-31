package m3flow

import (
	"context"
	"database/sql"
	"time"

	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
)

// GrantDeviceRead is for the trusted in-process gate after A3 verification.
func (api M2API) GrantDeviceRead(ctx context.Context, t devices.Ticket, rows ObjectReadRows, room, ref string, version, roomVersion uint64, until time.Time) error {
	return api.deviceReadTx(ctx, t, &until, func(tx *sql.Tx, a c.Actor) error {
		return rows.GrantRead(ctx, tx, a, room, ref, version, roomVersion, until)
	})
}

// RevokeDeviceRead revokes only the ticket verified by the trusted A3 gate.
func (api M2API) RevokeDeviceRead(ctx context.Context, t devices.Ticket, room, ref string, version uint64) error {
	return api.deviceReadTx(ctx, t, nil, func(tx *sql.Tx, _ c.Actor) error {
		return RevokeRead(ctx, tx, room, ref, version, &t)
	})
}

func (api M2API) deviceReadTx(ctx context.Context, t devices.Ticket, until *time.Time, apply func(*sql.Tx, c.Actor) error) error {
	if api.DB == nil || nilObjectDependency(ctx) || ctx.Err() != nil || nilObjectDependency(api.Authority) || apply == nil {
		return c.Unavailable
	}
	if !t.Scope.Valid() || t.Session == "" || t.Epoch == 0 {
		return c.Denied
	}
	tx, err := api.DB.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return c.Unavailable
	}
	defer tx.Rollback()

	safe := func(err error) error {
		if ctx.Err() != nil {
			return c.Unavailable
		}
		switch err {
		case c.Denied, c.Stale, c.Invalid:
			return err
		default:
			return c.Unavailable
		}
	}
	lock := func() (c.Actor, error) {
		a, err := api.Authority.LockActor(ctx, tx, t)
		if err != nil || ctx.Err() != nil {
			return c.Actor{}, safe(err)
		}
		if a.Ticket != t || !validSession(a) {
			return c.Actor{}, c.Denied
		}
		return a, nil
	}
	first, err := lock()
	if err != nil {
		return err
	}
	if err := apply(tx, first); err != nil || ctx.Err() != nil {
		return safe(err)
	}
	last, err := lock()
	if err != nil {
		return err
	}
	if last.At.Before(first.At) || (until != nil && !until.UTC().Truncate(time.Microsecond).After(last.At)) {
		return c.Denied
	}
	if ctx.Err() != nil || tx.Commit() != nil || ctx.Err() != nil {
		return c.Unavailable
	}
	return nil
}
