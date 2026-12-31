package host

import (
	"context"
	"time"

	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
	"ultratel.local/chat/internal/m3flow"
	"ultratel.local/chat/internal/storage"
)

// VerifiedFinish requires a repeatable, read-only snapshot that authenticates
// the exact ticket, command and inventory handle and checks current access and
// revocation on every call without consuming the proof.
func (s *FileService) VerifiedFinish(trusted m3flow.FinishSnapshot) (m3flow.FinishSnapshot, error) {
	if trusted == nil || !s.current() {
		return nil, c.Unavailable
	}
	return func(ctx context.Context, t devices.Ticket, cmd c.Command, r m3flow.TransferRequest) (c.Actor, c.Room, storage.Object, error) {
		if ownerNil(ctx) || ctx.Err() != nil || !s.current() {
			return c.Actor{}, c.Room{}, storage.Object{}, c.Unavailable
		}
		want, err := r.Command(t, cmd.ID)
		if err != nil || r.Op != "finishObject" || cmd != want {
			return c.Actor{}, c.Room{}, storage.Object{}, c.Stale
		}
		call, cancel := context.WithTimeout(ctx, 30*time.Minute)
		defer cancel()
		stop := context.AfterFunc(s.life, cancel)
		defer stop()

		read := func(call context.Context) (c.Actor, c.Room, storage.Object, error) {
			if call.Err() != nil || !s.current() {
				return c.Actor{}, c.Room{}, storage.Object{}, c.Unavailable
			}
			a, room, obj, err := trusted(call, t, cmd, r)
			if call.Err() != nil || !s.current() {
				return c.Actor{}, c.Room{}, storage.Object{}, c.Unavailable
			}
			if err != nil || a.Ticket != t {
				return c.Actor{}, c.Room{}, storage.Object{}, c.Denied
			}
			if obj.ID != r.Object || obj.Owner != a.Key() || obj.Room != room.ID || obj.Zone != s.zone {
				return c.Actor{}, c.Room{}, storage.Object{}, c.Stale
			}
			now := time.Now()
			if a.At.IsZero() || a.At.After(now) || now.Sub(a.At) > time.Second || !obj.Expires.After(now) {
				return c.Actor{}, c.Room{}, storage.Object{}, c.Stale
			}
			current := a
			current.At = now
			if current.Authorize() != nil {
				return c.Actor{}, c.Room{}, storage.Object{}, c.Denied
			}
			if _, err := storage.Begin(a, room, obj, s.zone); err != nil {
				return c.Actor{}, c.Room{}, storage.Object{}, c.Denied
			}
			return a, room, obj, nil
		}

		_, room, obj, err := read(call)
		if err != nil {
			return c.Actor{}, c.Room{}, storage.Object{}, err
		}
		bounded, release := context.WithDeadline(call, obj.Expires)
		defer release()
		if bounded.Err() != nil || !s.current() {
			return c.Actor{}, c.Room{}, storage.Object{}, c.Unavailable
		}
		if err := s.Prepare(bounded, obj.ID, obj.Upload); err != nil {
			return c.Actor{}, c.Room{}, storage.Object{}, c.Unavailable
		}
		a, freshRoom, freshObj, err := read(bounded)
		if err != nil {
			return c.Actor{}, c.Room{}, storage.Object{}, err
		}
		if freshRoom.ID != room.ID || freshObj != obj {
			return c.Actor{}, c.Room{}, storage.Object{}, c.Stale
		}
		if bounded.Err() != nil || !s.current() || ctx.Err() != nil {
			return c.Actor{}, c.Room{}, storage.Object{}, c.Unavailable
		}
		return a, freshRoom, freshObj, nil
	}, nil
}
