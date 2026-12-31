package host

import (
	"context"
	"database/sql"
	"time"

	"ultratel.local/chat/internal/alerts"
	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
	"ultratel.local/chat/internal/notify"
	inbox "ultratel.local/chat/m5inbox"
	r "ultratel.local/chat/m5runtime"
)

func bindWake(life context.Context, db *sql.DB, env string, verify alerts.VerifyHandle, ports *r.ChatDeliveries, w WakeServices) error {
	if ownerNil(life) || !chatContextLive(life) || db == nil || ports == nil ||
		!originEnvironment.MatchString(env) || ports.Environment != env ||
		w.Google.Environment != env || w.Google.Project != "ultratel-app" ||
		w.Google.Current == nil || w.Google.Issue == nil || w.Acquire == nil ||
		ports.Snapshot == nil || verify == nil || ports.Device.Load == nil ||
		ports.Stage != nil || ports.Device.Send != nil || ports.NoticeActor != nil || ports.Wake != nil {
		return errChatUnavailable
	}
	snapshot := ports.Snapshot
	actor := inbox.NoticeActor(env)
	stage := stageWake(env)
	deliver := func(ctx context.Context, req WakeRequest) error {
		if ownerNil(ctx) || !chatContextLive(life) || ctx.Err() != nil {
			return c.Unavailable
		}
		work, cancel := context.WithTimeout(ctx, 12*time.Second)
		defer cancel()
		stop := context.AfterFunc(life, cancel)
		defer stop()
		live := func() bool {
			return chatContextLive(life) && ctx.Err() == nil && chatContextLive(work)
		}
		if !live() {
			return c.Unavailable
		}
		revision, won, err := claimWake(work, db, env, req.Ticket, req.ID, req.Purpose)
		if !live() || err != nil {
			return c.Unavailable
		}
		if !won {
			return nil
		}
		eligible := true
		if req.Purpose == "alert" {
			req.Target, err = checkWake(work, db, env, req.Ticket, req.ID, revision, snapshot, verify)
			if !live() || (err != nil && err != c.Denied && err != c.Stale) {
				return c.Unavailable
			}
			eligible = err == nil && req.Target.Revision == uint64(revision)
		} else {
			eligible = validWakeNotice(req.Notice, req.Ticket.Scope.Device)
		}
		outcome := "dropped"
		if eligible {
			if !live() {
				return c.Unavailable
			}
			outcome = w.offer(work, req)
		}
		if !live() {
			return c.Unavailable
		}
		err = finishWake(work, db, env, req.Ticket, req.ID, req.Purpose, outcome)
		if !live() || err != nil {
			return c.Unavailable
		}
		return nil
	}
	wake := func(ctx context.Context, t devices.Ticket, id string) error {
		return deliver(ctx, WakeRequest{Environment: env, ID: id, Purpose: "alert", Ticket: t})
	}
	send := func(ctx context.Context, t devices.Ticket, id, session string, notice notify.Notice) error {
		if session == "" || session != t.Session {
			return c.Unavailable
		}
		return deliver(ctx, WakeRequest{Environment: env, ID: id, Purpose: "device", Ticket: t, Notice: notice})
	}
	if actor == nil || stage == nil || !chatContextLive(life) {
		return errChatUnavailable
	}
	ports.NoticeActor = actor
	ports.Stage = stage
	ports.Wake = wake
	ports.Device.Send = send
	return nil
}
