package host

import (
	"context"
	"database/sql"
	"sync/atomic"
	"time"

	"ultratel.local/chat/internal/access"
	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/control"
	"ultratel.local/chat/internal/devices"
	"ultratel.local/chat/internal/m3flow"
	inbox "ultratel.local/chat/m5inbox"
)

type accessPINRows struct {
	control.BoundPINRows
	fresh bool
}

func (p *accessPINRows) LockPIN(ctx context.Context, tx *sql.Tx, key string) (control.LockedPIN, error) {
	locked, err := p.BoundPINRows.LockPIN(ctx, tx, key)
	if err != nil || (locked.Input.NewSession != "") != p.fresh {
		return control.LockedPIN{}, c.Unavailable
	}
	return locked, nil
}

func accessKeyValid(key string) bool {
	if len(key) == 0 || len(key) > 256 {
		return false
	}
	for i := 0; i < len(key); i++ {
		if key[i] < 0x21 || key[i] > 0x7e || key[i] == ',' {
			return false
		}
	}
	return true
}

func mobileAccessProjection(env, key, platform string, until SessionDeadline, live func(context.Context) bool) control.MobileProjection {
	var used atomic.Bool
	return func(ctx context.Context, tx *sql.Tx, b control.MobileBinding, before devices.Registry, mutation control.Mutation) error {
		if !used.CompareAndSwap(false, true) || tx == nil || !live(ctx) {
			return c.Unavailable
		}
		in, after, reply := b.Input, mutation.Next.Registry, mutation.Reply
		id := in.Scope.Device
		if in.Operation != key || mutation.AttemptedAt().IsZero() || !in.Scope.Valid() || in.Current != (devices.Ticket{}) ||
			in.NewSession == "" || in.NewSession == before.Machines[id].Session ||
			!in.Info.Platform.Mobile() || string(in.Info.Platform) != platform ||
			b.Installation == "" || b.Lifetime == "" || b.FlowID == "" || b.Challenge == "" || b.VerifyOperation == "" ||
			before.Machines == nil || after.Machines == nil || b.Owner != before.Owner || b.Owner != after.Owner ||
			before.Scope(id) != in.Scope || after.Scope(id) != in.Scope ||
			reply.Status != access.Restart && reply.Restart != nil {
			return c.Unavailable
		}
		var deadline time.Time
		switch reply.Status {
		case access.Open:
			next := after.Machines[id]
			if reply.Ticket.Scope != in.Scope || reply.Ticket.Session != in.NewSession || !after.Current(reply.Ticket) ||
				!next.Unlocked || next.Info.Platform != in.Info.Platform || !live(ctx) {
				return c.Unavailable
			}
			var err error
			deadline, err = until(ctx, tx, env, key, reply.Ticket)
			if err != nil || !live(ctx) || deadline.IsZero() || deadline.Location() != time.UTC || !deadline.After(next.Info.LoginAt) {
				return c.Unavailable
			}
		case access.Restart:
			if reply.Restart == nil || *reply.Restart != (access.Request{Scope: in.Scope, Operation: key}) || reply.Ticket != (devices.Ticket{}) {
				return c.Unavailable
			}
		case access.Wrong, access.Timed, access.RemoteLocked:
			if reply.Ticket != (devices.Ticket{}) {
				return c.Unavailable
			}
		default:
			return c.Unavailable
		}
		if !live(ctx) {
			return c.Unavailable
		}
		if err := inbox.ProjectPINAccess(ctx, tx, env, in, before, mutation, deadline); err != nil || !live(ctx) {
			return c.Unavailable
		}
		return nil
	}
}

func bindAccess(environment string, base m3flow.EntryRoutes, until SessionDeadline, life func() bool) (m3flow.EntryRoutes, error) {
	if !originEnvironment.MatchString(environment) || base.Admit == nil || until == nil || life == nil || !life() {
		return m3flow.EntryRoutes{}, c.Unavailable
	}
	routes := base
	routes.Admit = func(ctx context.Context, env string, evidence m3flow.EntryEvidence) (m3flow.EntryLease, error) {
		if ownerNil(ctx) || ctx.Err() != nil || env != environment || !life() {
			return m3flow.EntryLease{}, c.Unavailable
		}
		lease, err := base.Admit(ctx, env, evidence)
		if err != nil {
			return lease, err
		}
		op, key := evidence.Operation, evidence.Key
		if op != "unlock" && op != "refreshLocked" {
			return lease, nil
		}
		failed := m3flow.EntryLease{Release: lease.Release}
		if lease.Operation != op || lease.Key != key || !accessKeyValid(key) ||
			lease.Commands == nil || lease.Commands.Operation != op || lease.Commands.Key != key ||
			lease.Restart != nil || lease.Current == nil || lease.Release == nil || lease.Read == nil {
			return failed, c.Unavailable
		}
		cmd := *lease.Commands
		fresh := false
		mobile := false
		if op == "unlock" {
			switch cmd.UnlockClass {
			case "session":
			case "qr":
				fresh = true
			case "login":
				fresh = true
				switch cmd.Platform {
				case "IP", "AN":
					mobile = true
				case "PA", "TA", "MC", "WN", "WB":
				default:
					return failed, c.Unavailable
				}
			default:
				return failed, c.Unavailable
			}
		}
		if fresh && (evidence.Flow == "" || evidence.Bearer != "") ||
			!fresh && (evidence.Bearer == "" || evidence.Flow != "") ||
			mobile && (ownerNil(cmd.Access.Provider) || cmd.Access.Project != nil) {
			return failed, c.Unavailable
		}
		current := lease.Current
		live := func(callCtx context.Context) bool {
			return !ownerNil(callCtx) && ctx.Err() == nil && callCtx.Err() == nil && life() &&
				current() && life() && ctx.Err() == nil && callCtx.Err() == nil
		}
		if !live(ctx) {
			return failed, c.Unavailable
		}
		switch {
		case op == "refreshLocked":
			cmd.Refresh, err = guardRefresh(env, key, cmd.Refresh, live)
		case mobile:
			cmd.Access.Project = mobileAccessProjection(env, key, cmd.Platform, until, live)
		default:
			if _, wrapped := cmd.PIN.(*accessPINRows); wrapped {
				return failed, c.Unavailable
			}
			var rows control.BoundPINRows
			rows, err = guardPIN(env, key, cmd.PIN, until, live)
			if err == nil {
				cmd.PIN = &accessPINRows{BoundPINRows: rows, fresh: fresh}
			}
		}
		if err != nil || !live(ctx) {
			return failed, c.Unavailable
		}
		lease.Commands = &cmd
		lease.Current = func() bool { return live(ctx) }
		return lease, nil
	}
	return routes, nil
}
