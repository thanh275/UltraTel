package host

import (
	"context"
	"database/sql"
	"time"

	"ultratel.local/chat/internal/access"
	"ultratel.local/chat/internal/control"
	"ultratel.local/chat/internal/devices"
	"ultratel.local/chat/internal/identity"
	"ultratel.local/chat/internal/notify"
	inbox "ultratel.local/chat/m5inbox"
)

// SessionDeadline resolves the issued session's expiry under the same transaction locks.
type SessionDeadline func(context.Context, *sql.Tx, string, string, devices.Ticket) (time.Time, error)

type pinRows struct {
	env, key string
	rows     control.BoundPINRows
	until    SessionDeadline
	live     func(context.Context) bool
	stage    uint8
	tx       *sql.Tx
	input    control.Input
	before   devices.Registry
	at       time.Time
	reply    control.Result
}

func guardPIN(env, key string, rows control.BoundPINRows, until SessionDeadline, live func(context.Context) bool) (control.BoundPINRows, error) {
	if !originEnvironment.MatchString(env) || len(key) == 0 || len(key) > 256 || ownerNil(rows) || until == nil || live == nil {
		return nil, identity.Unavailable
	}
	for i := 0; i < len(key); i++ {
		if key[i] < 0x21 || key[i] > 0x7e || key[i] == ',' {
			return nil, identity.Unavailable
		}
	}
	if _, wrapped := rows.(*pinRows); wrapped {
		return nil, identity.Unavailable
	}
	return &pinRows{env: env, key: key, rows: rows, until: until, live: live}, nil
}

func (p *pinRows) pinLive(ctx context.Context) bool {
	return !ownerNil(ctx) && ctx.Err() == nil && p.live != nil && p.live(ctx) && ctx.Err() == nil
}

func (p *pinRows) LockPIN(ctx context.Context, tx *sql.Tx, key string) (control.LockedPIN, error) {
	if p == nil || p.stage != 0 {
		return control.LockedPIN{}, identity.Unavailable
	}
	p.stage = 3
	if tx == nil || key != p.key || !p.pinLive(ctx) {
		return control.LockedPIN{}, identity.Unavailable
	}
	locked, err := p.rows.LockPIN(ctx, tx, key)
	if err != nil || !p.pinLive(ctx) {
		return control.LockedPIN{}, identity.Unavailable
	}
	in, r := locked.Input, locked.Snapshot.Registry
	if in.Operation != key || !in.Scope.Valid() || r.Machines == nil || r.Scope(in.Scope.Device) != in.Scope ||
		locked.At.IsZero() || locked.EventID == "" || ownerNil(locked.Proof) {
		return control.LockedPIN{}, identity.Unavailable
	}
	if in.NewSession != "" {
		if in.Current != (devices.Ticket{}) || ownerNil(locked.Binding) {
			return control.LockedPIN{}, identity.Unavailable
		}
	} else if in.Current.Scope != in.Scope || !r.Current(in.Current) {
		return control.LockedPIN{}, identity.Unavailable
	}
	p.tx, p.input, p.at = tx, in, locked.At
	p.before = r.Copy()
	locked.Snapshot.Registry = p.before.Copy()
	if !p.pinLive(ctx) {
		return control.LockedPIN{}, identity.Unavailable
	}
	p.stage = 1
	return locked, nil
}

func pinCopyReply(reply control.Result) control.Result {
	if reply.Restart != nil {
		restart := *reply.Restart
		reply.Restart = &restart
	}
	return reply
}

func (p *pinRows) pinValidReply(r devices.Registry, reply control.Result) bool {
	in := p.input
	if r.Machines == nil || r.Scope(in.Scope.Device) != in.Scope ||
		reply.Status != access.Open && reply.Ticket != (devices.Ticket{}) ||
		reply.Status != access.Restart && reply.Restart != nil {
		return false
	}
	switch reply.Status {
	case access.Open:
		session := in.NewSession
		if session == "" {
			session = in.Current.Session
		} else if session == p.before.Machines[in.Scope.Device].Session {
			return false
		}
		return reply.Ticket.Scope == in.Scope && reply.Ticket.Session == session && r.Authorize(reply.Ticket, p.at)
	case access.Restart:
		return reply.Restart != nil && *reply.Restart == (access.Request{Scope: in.Scope, Operation: in.Operation})
	case access.Wrong, access.Timed, access.RemoteLocked:
		return true
	default:
		return false
	}
}

func (p *pinRows) SavePIN(ctx context.Context, tx *sql.Tx, key string, m control.Mutation, alerts []notify.PINAlert, notices []control.LoginNotice) (int64, error) {
	if p == nil || p.stage != 1 {
		return 0, identity.Unavailable
	}
	p.stage = 3
	if tx == nil || tx != p.tx || key != p.key || !p.pinLive(ctx) || !m.AttemptedAt().Equal(p.at) || !p.pinValidReply(m.Next.Registry, m.Reply) {
		return 0, identity.Unavailable
	}
	m.Next.Registry = m.Next.Registry.Copy()
	m.Reply = pinCopyReply(m.Reply)
	p.reply = pinCopyReply(m.Reply)
	var deadline time.Time
	if m.Reply.Status == access.Open && p.input.NewSession != "" {
		if !p.pinLive(ctx) {
			return 0, identity.Unavailable
		}
		var err error
		deadline, err = p.until(ctx, tx, p.env, key, m.Reply.Ticket)
		if err != nil || !p.pinLive(ctx) || !deadline.After(p.at) {
			return 0, identity.Unavailable
		}
	}
	if !p.pinLive(ctx) {
		return 0, identity.Unavailable
	}
	if err := inbox.ProjectPINAccess(ctx, tx, p.env, p.input, p.before.Copy(), m, deadline); err != nil || !p.pinLive(ctx) {
		return 0, identity.Unavailable
	}
	n, err := p.rows.SavePIN(ctx, tx, key, m, alerts, notices)
	if err != nil || n != 1 || !p.pinLive(ctx) {
		return 0, identity.Unavailable
	}
	p.stage = 2
	return 1, nil
}

func (p *pinRows) RequirePIN(ctx context.Context, tx *sql.Tx, key string, in control.Input, reply control.Result) (bool, error) {
	if p == nil || p.stage != 2 {
		return false, identity.Unavailable
	}
	p.stage = 3
	if tx == nil || tx != p.tx || key != p.key || in != p.input || !p.pinLive(ctx) {
		return false, identity.Unavailable
	}
	want := p.reply
	if (reply.Restart == nil) != (want.Restart == nil) || reply.Restart != nil && *reply.Restart != *want.Restart {
		return false, identity.Unavailable
	}
	reply.Restart = want.Restart
	if reply != want || !p.pinLive(ctx) {
		return false, identity.Unavailable
	}
	ok, err := p.rows.RequirePIN(ctx, tx, key, in, pinCopyReply(want))
	if err != nil || !ok || !p.pinLive(ctx) {
		return false, identity.Unavailable
	}
	return true, nil
}
