package host

import (
	"context"
	"time"

	"ultratel.local/chat/internal/alerts"
	"ultratel.local/chat/internal/devices"
	"ultratel.local/chat/internal/notify"
)

type WakeServices struct {
	Google GoogleSession
	// Acquire must use the matching encrypted vault and verify the exact
	// ticket, device, consent, installation, environment, event and committed
	// revision. Keep rights and expiry checked through handoff. Locked or
	// revoked recipients may receive only authorized control refreshes.
	Acquire func(context.Context, WakeRequest) (WakeLease, error)
}

type WakeRequest struct {
	Environment, ID, Purpose string
	Ticket                   devices.Ticket
	Target                   alerts.Target
	Notice                   notify.Notice
}

// WakeLease is private and short-lived. Current rechecks the entire binding.
// The authority closes Revoked immediately on loss of authority or expiry.
// Signal performs one session-bound, content-free native refresh. Invalidate
// must atomically remove only the exact still-current leased binding.
// All I/O must honor cancellation. Release also covers partial acquisitions.
type WakeLease struct {
	Target     alerts.Target
	FID        string
	Current    func() bool
	Revoked    <-chan struct{}
	Signal     func(context.Context) error
	Invalidate func(context.Context) error
	Release    func()
}

func validWakeNotice(n notify.Notice, recipient string) bool {
	switch n.Kind {
	case "refresh_control", "new_message":
		return n == (notify.Notice{Kind: n.Kind})
	case "wrong_pin", "new_device", "identity_changed", "renamed":
		if !n.Private || n.Target == "" || n.Target == recipient || n.Revision == 0 {
			return false
		}
		if n.Kind == "wrong_pin" {
			return n.FailNo == 1 || n.FailNo == 2 || n.FailNo == 5 || n.FailNo == 10 || n.FailNo >= 15
		}
		return n.FailNo == 0
	default:
		return false
	}
}

func (s WakeServices) offer(ctx context.Context, r WakeRequest) (result string) {
	attempted := false
	defer func() {
		if recover() != nil {
			result = "dropped"
			if attempted {
				result = "unknown"
			}
		}
	}()
	if ctx == nil || ctx.Err() != nil || s.Acquire == nil ||
		s.Google.Environment != r.Environment || s.Google.Project != "ultratel-app" {
		return "dropped"
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	deadline, ok := ctx.Deadline()
	if !ok {
		return "dropped"
	}
	if _, _, err := wakeKey(r.Environment, r.Ticket, r.ID); err != nil {
		return "dropped"
	}
	switch r.Purpose {
	case "alert":
		if r.Notice != (notify.Notice{}) || r.Target.Environment != r.Environment ||
			r.Target.Ticket != r.Ticket || r.Target.Revision == 0 || r.Target.Handle == "" {
			return "dropped"
		}
	case "device":
		if r.Target != (alerts.Target{}) || !validWakeNotice(r.Notice, r.Ticket.Scope.Device) {
			return "dropped"
		}
	default:
		return "dropped"
	}
	if ctx.Err() != nil || !time.Now().Before(deadline) {
		return "dropped"
	}
	lease, err := s.Acquire(ctx, r)
	if lease.Release != nil {
		defer lease.Release()
	}
	t := lease.Target
	if err != nil || lease.Release == nil || lease.Current == nil || lease.Revoked == nil ||
		t.Environment != r.Environment || t.Ticket != r.Ticket || t.Revision == 0 || t.Handle == "" ||
		(r.Purpose == "alert" && t != r.Target) {
		return "dropped"
	}
	switch t.Platform {
	case "IP", "AN", "PA", "TA":
		if lease.Signal != nil || lease.Invalidate == nil || s.Google.Current == nil || s.Google.Issue == nil ||
			len(lease.FID) == 0 || len(lease.FID) > 4096 {
			return "dropped"
		}
		for i := 0; i < len(lease.FID); i++ {
			if b := lease.FID[i]; b < 0x21 || b > 0x7e || b == ',' {
				return "dropped"
			}
		}
	case "MC", "WN", "WB":
		if lease.Signal == nil || lease.FID != "" {
			return "dropped"
		}
	default:
		return "dropped"
	}
	live := func() bool {
		select {
		case <-lease.Revoked:
			cancel()
			return false
		default:
			return ctx.Err() == nil && time.Now().Before(deadline)
		}
	}
	current := func() bool {
		return live() && lease.Current() && live()
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		select {
		case <-lease.Revoked:
			cancel()
		case <-ctx.Done():
		}
	}()
	defer func() {
		cancel()
		<-done
	}()
	if !current() {
		return "dropped"
	}
	if lease.Signal != nil {
		attempted = true
		if lease.Signal(ctx) != nil || !current() {
			return "unknown"
		}
		return "accepted"
	}
	if !s.Google.Current(ctx, r.Environment, s.Google.Project, "device-wake") || !current() {
		return "dropped"
	}
	attempted = true
	accepted, unregistered := sendWake(ctx, s.Google, r.Environment, t.Platform, lease.FID, current)
	if accepted == unregistered || !current() {
		return "unknown"
	}
	if accepted {
		return "accepted"
	}
	if lease.Invalidate(ctx) != nil {
		return "unknown"
	}
	return "invalid"
}
