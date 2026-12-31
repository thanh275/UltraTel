// N1: M5-V21/measure/supervise.go
package measure

import (
	"bytes"
	"context"
	"sync"
	"time"

	"ultratel.local/chat/internal/metricwire"
)

type operation uint8

const (
	readSlot operation = iota + 1
	signSlot
	submitSlot
)

// The provisioner checks current issuer authority and the exact slot grant.
// A successful check is valid only for the requested operation.
type permission func(context.Context, metricwire.Pin, operation) error

type slotConfig struct {
	pin      metricwire.Pin
	permit   permission
	count    Authority[Rows[CountPoint]]
	capacity Authority[CapacityPoint]
	status   Authority[ServicePoint]
	limit    int64
	sign     metricwire.Sign
	submit   Submit
}

type supervisedSlot struct {
	mu sync.Mutex
	slotConfig
}

type supervisor struct {
	environment string
	day         *time.Location
	slots       map[string]*supervisedSlot
}

func (s slotConfig) valid(environment, name string) bool {
	if !s.pin.Valid() || s.pin.Environment != environment || s.pin.Name != name ||
		s.permit == nil || s.sign == nil || s.submit == nil {
		return false
	}
	switch name {
	case "online", "messagesToday", "connections", "alerts":
		return s.count != nil && s.capacity == nil && s.status == nil &&
			s.limit >= 1 && s.limit <= Largest
	case "cpu", "ram", "disk", "bandwidth":
		return s.count == nil && s.capacity != nil && s.status == nil && s.limit == 0
	case "chat", "calls", "database", "r2", "sms", "email":
		return s.count == nil && s.capacity == nil && s.status != nil && s.limit == 0
	default:
		return false
	}
}

// metadataDay is the pinned Metadata.Location reference supplied privately.
// day is the independently provisioned source-side calendar reference.
func newSupervisor(environment string, metadataDay, day *time.Location,
	config map[string]slotConfig) (*supervisor, error) {
	if environment == "" || metadataDay == nil || day == nil ||
		day == time.Local || day != metadataDay || len(config) != 14 {
		return nil, Unavailable
	}
	s := &supervisor{
		environment: environment,
		day:         day,
		slots:       make(map[string]*supervisedSlot, 14),
	}
	for name, cfg := range config {
		if !cfg.valid(environment, name) {
			return nil, Unavailable
		}
		cfg.pin.Key = bytes.Clone(cfg.pin.Key)
		s.slots[name] = &supervisedSlot{slotConfig: cfg}
	}
	return s, nil
}

func (s *supervisedSlot) allowed(ctx context.Context, op operation) bool {
	if ctx == nil || ctx.Err() != nil || s.permit == nil {
		return false
	}
	p := s.pin
	p.Key = bytes.Clone(p.Key)
	return s.permit(ctx, p, op) == nil && ctx.Err() == nil
}

type supervisedRows struct {
	slot *supervisedSlot
	rows Rows[CountPoint]
}

func (r *supervisedRows) Next(ctx context.Context) (CountPoint, bool, error) {
	if !r.slot.allowed(ctx, readSlot) {
		return CountPoint{}, false, Unavailable
	}
	x, ok, err := r.rows.Next(ctx)
	if err != nil || ctx.Err() != nil {
		return CountPoint{}, false, Unavailable
	}
	return x, ok, nil
}

// Cleanup must remain possible after cancellation or revocation.
func (r *supervisedRows) Close() error {
	return r.rows.Close()
}

func (s *supervisedSlot) readCount(ctx context.Context) (ObservedWindow, Rows[CountPoint], error) {
	if !s.allowed(ctx, readSlot) {
		return ObservedWindow{}, nil, Unavailable
	}
	w, rows, err := s.count(ctx)
	if err != nil || rows == nil {
		return ObservedWindow{}, nil, Unavailable
	}
	if ctx.Err() != nil || w.Slot != s.pin.Name || !w.Valid(s.pin) {
		_ = rows.Close()
		return ObservedWindow{}, nil, Unavailable
	}
	return w, &supervisedRows{slot: s, rows: rows}, nil
}

func guardedSource[T any](s *supervisedSlot, source Authority[T]) Authority[T] {
	return func(ctx context.Context) (ObservedWindow, T, error) {
		var zero T
		if !s.allowed(ctx, readSlot) {
			return ObservedWindow{}, zero, Unavailable
		}
		w, x, err := source(ctx)
		if err != nil || ctx.Err() != nil || w.Slot != s.pin.Name || !w.Valid(s.pin) {
			return ObservedWindow{}, zero, Unavailable
		}
		return w, x, nil
	}
}

func (s *supervisedSlot) signReading(ctx context.Context, data []byte) ([]byte, error) {
	if !s.allowed(ctx, signSlot) {
		return nil, Unavailable
	}
	sig, err := s.sign(ctx, data)
	if err != nil || ctx.Err() != nil {
		return nil, Unavailable
	}
	return sig, nil
}

func (s *supervisedSlot) submitReading(ctx context.Context, name string, packet []byte) error {
	if name != s.pin.Name || len(packet) == 0 || len(packet) > metricwire.MaxPacket ||
		!s.allowed(ctx, submitSlot) {
		return Unavailable
	}
	if s.submit(ctx, name, packet) != nil || ctx.Err() != nil {
		return Unavailable
	}
	return nil
}

// dispatch performs one local attempt. A nil error reports only the return
// of the provisioned Submit, never receipt, persistence or job completion.
func (s *supervisor) dispatch(ctx context.Context, name string) error {
	if s == nil || ctx == nil || ctx.Err() != nil || s.day == nil || s.day == time.Local {
		return Unavailable
	}
	slot := s.slots[name]
	if slot == nil || !slot.mu.TryLock() {
		return Unavailable
	}
	defer slot.mu.Unlock()

	if ctx.Err() != nil || !slot.valid(s.environment, name) {
		return Unavailable
	}
	p := slot.pin
	var err error
	switch name {
	case "online", "messagesToday", "connections", "alerts":
		err = PublishCount(ctx, p, slot.limit, s.day,
			slot.readCount, slot.signReading, slot.submitReading)
	case "cpu", "ram", "disk", "bandwidth":
		err = PublishCapacity(ctx, p,
			guardedSource(slot, slot.capacity), slot.signReading, slot.submitReading)
	case "chat", "calls", "database", "r2", "sms", "email":
		err = PublishStatus(ctx, p,
			guardedSource(slot, slot.status), slot.signReading, slot.submitReading)
	default:
		return Unavailable
	}
	if err != nil || ctx.Err() != nil {
		return Unavailable
	}
	return nil
}
