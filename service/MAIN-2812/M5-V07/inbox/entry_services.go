package inbox

import (
	"context"
	"sync"
	"time"

	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
	"ultratel.local/chat/internal/groups"
	"ultratel.local/chat/internal/m3flow"
	"ultratel.local/chat/internal/rtc"
	r "ultratel.local/chat/m5runtime"
)

// EntryCommands is valid only during serve. The trusted supervisor must verify
// independent, fresh, single-use A3 proof for each exact operation, payload,
// ticket, environment and deadline. A ticket alone grants nothing. Revalidate
// authorization at handoff, cancel on revocation and honor cancellation.
type EntryCommands interface {
	ServeAttachment(context.Context, devices.Ticket, c.Command, rtc.Connected) error
	UpdateDeviceRead(context.Context, r.ReadDirective) error
	EndOwnSession(context.Context, devices.Ticket, string) error
	ReadGroupLine(context.Context, devices.Ticket, string, uint64) (groups.SystemLine, error)
	DeliverObject(context.Context, devices.Ticket, RoomKey, string, time.Duration) error
	DeliverCall(context.Context, devices.Ticket, RoomKey, string) error
}

type entryCommands struct {
	host   *r.ChatHost
	rooms  RoomDelivery
	parent context.Context
	worker context.Context
	gate   context.Context
	cancel context.CancelFunc
	mu     sync.Mutex
	stopped bool
	wg     sync.WaitGroup
}

func entryContextLive(ctx context.Context, bounded bool) bool {
	if missingReceiver(ctx) || ctx.Done() == nil || ctx.Err() != nil {
		return false
	}
	deadline, ok := ctx.Deadline()
	return (!bounded && !ok) || (ok && time.Now().Before(deadline))
}

func (s *entryCommands) live() bool {
	return entryContextLive(s.parent, false) && entryContextLive(s.worker, true) && entryContextLive(s.gate, true)
}

func (s *entryCommands) stop() {
	s.mu.Lock()
	s.stopped = true
	s.mu.Unlock()
	s.cancel()
	s.wg.Wait()
}

func (s *entryCommands) run(ctx context.Context, t devices.Ticket, call func(context.Context) error) error {
	if s == nil || !t.Scope.Valid() || t.Session == "" || t.Epoch == 0 || !entryContextLive(ctx, true) || !s.live() {
		return c.Unavailable
	}
	s.mu.Lock()
	if s.stopped {
		s.mu.Unlock()
		return c.Unavailable
	}
	s.wg.Add(1)
	s.mu.Unlock()
	defer s.wg.Done()

	deadline, _ := ctx.Deadline()
	if until, _ := s.gate.Deadline(); until.Before(deadline) {
		deadline = until
	}
	lease, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	unlink := context.AfterFunc(s.gate, cancel)
	defer unlink()
	live := func() bool {
		if !s.live() || !entryContextLive(ctx, true) || !entryContextLive(lease, true) {
			return false
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		return !s.stopped && time.Now().Before(deadline) && lease.Err() == nil && ctx.Err() == nil && s.gate.Err() == nil && s.worker.Err() == nil && s.parent.Err() == nil
	}
	if !live() {
		return c.Unavailable
	}
	err := call(lease)
	if !live() || err != nil {
		return c.Unavailable
	}
	return nil
}

func (s *entryCommands) ServeAttachment(ctx context.Context, t devices.Ticket, cmd c.Command, source rtc.Connected) error {
	if missingReceiver(source) {
		return c.Unavailable
	}
	return s.run(ctx, t, func(lease context.Context) error {
		return s.host.ServeAttachment(lease, t, cmd, source)
	})
}

func (s *entryCommands) UpdateDeviceRead(ctx context.Context, d r.ReadDirective) error {
	return s.run(ctx, d.Ticket, func(lease context.Context) error {
		return s.host.UpdateDeviceRead(lease, d)
	})
}

func (s *entryCommands) EndOwnSession(ctx context.Context, t devices.Ticket, op string) error {
	return s.run(ctx, t, func(lease context.Context) error {
		return s.host.EndOwnSession(lease, t, op)
	})
}

func (s *entryCommands) ReadGroupLine(ctx context.Context, t devices.Ticket, room string, seq uint64) (groups.SystemLine, error) {
	var line groups.SystemLine
	err := s.run(ctx, t, func(lease context.Context) error {
		var err error
		line, err = s.host.ReadGroupLine(lease, t, room, seq)
		return err
	})
	if err != nil {
		return groups.SystemLine{}, c.Unavailable
	}
	return line, nil
}

func (s *entryCommands) DeliverObject(ctx context.Context, t devices.Ticket, k RoomKey, ref string, ttl time.Duration) error {
	return s.run(ctx, t, func(lease context.Context) error {
		return s.rooms.DeliverObject(lease, t, k, ref, ttl)
	})
}

func (s *entryCommands) DeliverCall(ctx context.Context, t devices.Ticket, k RoomKey, id string) error {
	return s.run(ctx, t, func(lease context.Context) error {
		return s.rooms.DeliverCall(lease, t, k, id)
	})
}

// RunEntryServices runs one trusted in-process supervisor. Keep all dependencies
// immutable, provision a separate restricted room connector and cancel ctx on
// revocation. Serve must obey its context and enforce the EntryCommands contract.
func RunEntryServices(ctx context.Context, h r.ChatHost, environment string, source m3flow.EntryRoutes, enrollment EnrollmentWriter, d r.ChatDeliveries, next r.ChatNext, rooms RoomDelivery, serve func(context.Context, EntryCommands) error) error {
	if missingReceiver(ctx) {
		return c.Unavailable
	}
	failure := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		return c.Unavailable
	}
	if !entryContextLive(ctx, false) || next == nil || serve == nil ||
		d.Environment != environment || rooms.Rooms.Environment != environment ||
		rooms.Rooms.Primary == nil || rooms.Rooms.Primary == h.ChatDB || rooms.Rooms.Primary == h.PolicyDB ||
		missingReceiver(rooms.Current) || missingReceiver(rooms.Objects) || missingReceiver(rooms.Calls) ||
		missingReceiver(rooms.HandoffObject) || missingReceiver(rooms.HandoffCall) {
		return failure()
	}
	host, err := NewEntryHost(h, environment, source, enrollment)
	if err != nil || host == nil || !entryContextLive(ctx, false) {
		return failure()
	}
	err = host.RunWithEvents(ctx, d, next, func(worker context.Context) error {
		if !entryContextLive(worker, true) || !entryContextLive(ctx, false) {
			return c.Unavailable
		}
		gate, cancel := context.WithCancel(worker)
		commands := &entryCommands{host: host, rooms: rooms, parent: ctx, worker: worker, gate: gate, cancel: cancel}
		defer commands.stop()
		if !commands.live() {
			return c.Unavailable
		}
		if err := serve(gate, commands); err != nil {
			return c.Unavailable
		}
		return nil
	})
	if err != nil || !entryContextLive(ctx, false) {
		return failure()
	}
	return nil
}
