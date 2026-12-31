package measure

import (
	"context"
	"math/bits"
	"time"

	"ultratel.local/chat/internal/metricwire"
)

// Authority is provisioned privately for one authenticated source and slot.
// It certifies an immutable snapshot, independent Expected and exact units.
// Never construct it from an admin request, received packet or local guess.
// An error transfers no resource. Rows follow the Open/Close contract.
type Authority[T any] func(context.Context) (ObservedWindow, T, error)

type ObservedWindow struct {
	Window
	Slot string
	From time.Time // UTC instant of the D1 day boundary or interval start; zero otherwise
}

func (w ObservedWindow) single(p metricwire.Pin, at time.Time) bool {
	return w.Slot == p.Name && w.Expected == 1 && w.At == at && w.Valid(p)
}

type CountKind uint8

const (
	OnlineAccount CountKind = iota + 1
	CommittedMessage
	LiveConnection
	SystemAlert
)

// Key is the canonical account, logical message, connection or alert key.
// The authority emits one qualifying entity per key, never a device for
// online, a delivery attempt, a retry or a received telemetry packet.
// At is the snapshot time, except for the original message commit time.
type CountPoint struct {
	Kind CountKind
	Key  string
	At   time.Time
}

func PublishCount(ctx context.Context, p metricwire.Pin, limit int64,
	day *time.Location, source Authority[Rows[CountPoint]],
	sign metricwire.Sign, submit Submit) error {
	if ctx == nil || source == nil {
		return Unavailable
	}
	var kind CountKind
	switch p.Name {
	case "online":
		kind = OnlineAccount
	case "messagesToday":
		if day == nil || day == time.Local {
			return Unavailable
		}
		kind = CommittedMessage
	case "connections":
		kind = LiveConnection
	case "alerts":
		kind = SystemAlert
	default:
		return Unavailable
	}
	read := func(ctx context.Context) (metricwire.Observation, error) {
		var last string
		var start time.Time
		open := func(ctx context.Context) (Window, Rows[CountPoint], error) {
			w, rows, err := source(ctx)
			if err != nil {
				return Window{}, nil, Unavailable
			}
			if w.Slot != p.Name || !w.Valid(p) {
				w.Complete = false
			} else if kind == CommittedMessage {
				local := w.At.In(day)
				start = time.Date(local.Year(), local.Month(), local.Day(), 0, 0, 0, 0, day).UTC()
				if start.After(w.At) {
					w.Complete = false
				}
			}
			// Check the certified scope even for an empty snapshot. Sum owns Close.
			if w.From != start {
				w.Complete = false
			}
			return w.Window, rows, nil
		}
		add := func(at time.Time, x CountPoint) (int64, error) {
			if x.Kind != kind || x.Key <= last || x.At.IsZero() || x.At.Location() != time.UTC || x.At.After(at) {
				return 0, Unavailable
			}
			if kind == CommittedMessage {
				if x.At.Before(start) {
					return 0, Unavailable
				}
			} else if x.At != at {
				return 0, Unavailable
			}
			last = x.Key
			return 1, nil
		}
		return Sum(ctx, p, limit, open, add)
	}
	return Send(ctx, p, read, sign, submit)
}

// Exactly one resource shape is present. A nil field is not a measured 0.
// Ticks are matched busy/total deltas over (From, At]; TrafficBytes is
// the certified byte delta over that interval, never a cumulative counter.
// RAMBytes and DiskBytes are authoritative used bytes at At.
type CapacityPoint struct {
	At                    time.Time
	BusyTicks, TotalTicks *int64
	RAMBytes, DiskBytes   *int64
	TrafficBytes          *int64
}

// Floor the exact nonnegative ratio. Check the division precondition
// before Div64 and the wire bound before converting to int64.
func observedRatio(n, factor, divisor int64) (int64, error) {
	if n < 0 || factor <= 0 || divisor <= 0 {
		return 0, Unavailable
	}
	hi, lo := bits.Mul64(uint64(n), uint64(factor))
	if hi >= uint64(divisor) {
		return 0, Unavailable
	}
	q, _ := bits.Div64(hi, lo, uint64(divisor))
	if q > uint64(Largest) {
		return 0, Unavailable
	}
	return int64(q), nil
}

func (x CapacityPoint) value(w ObservedWindow) (int64, error) {
	if w.Slot == "ram" || w.Slot == "disk" {
		used, other := x.RAMBytes, x.DiskBytes
		if w.Slot == "disk" {
			used, other = other, used
		}
		if !w.From.IsZero() || used == nil || other != nil || x.BusyTicks != nil || x.TotalTicks != nil || x.TrafficBytes != nil || *used < 0 || *used > Largest {
			return 0, Unavailable
		}
		return *used, nil
	}
	span := w.At.Sub(w.From)
	if x.RAMBytes != nil || x.DiskBytes != nil || w.From.IsZero() || w.From.Location() != time.UTC || w.From.Nanosecond()%1000 != 0 || span <= 0 || w.From.Add(span) != w.At {
		return 0, Unavailable
	}
	switch w.Slot {
	case "cpu":
		if x.BusyTicks == nil || x.TotalTicks == nil || x.TrafficBytes != nil || *x.BusyTicks > *x.TotalTicks {
			return 0, Unavailable
		}
		return observedRatio(*x.BusyTicks, 100, *x.TotalTicks)
	case "bandwidth":
		if x.TrafficBytes == nil || x.BusyTicks != nil || x.TotalTicks != nil {
			return 0, Unavailable
		}
		return observedRatio(*x.TrafficBytes, 1000000, span.Microseconds())
	default:
		return 0, Unavailable
	}
}

func PublishCapacity(ctx context.Context, p metricwire.Pin,
	source Authority[CapacityPoint], sign metricwire.Sign, submit Submit) error {
	if ctx == nil || source == nil {
		return Unavailable
	}
	switch p.Name {
	case "cpu", "ram", "disk", "bandwidth":
	default:
		return Unavailable
	}
	read := func(ctx context.Context) (metricwire.Observation, error) {
		w, x, err := source(ctx)
		if err != nil || ctx.Err() != nil || !w.single(p, x.At) {
			return metricwire.Observation{}, Unavailable
		}
		n, err := x.value(w)
		if err != nil {
			return metricwire.Observation{}, Unavailable
		}
		return metricwire.Observation{Measured: w.At, Value: &n}, nil
	}
	return Send(ctx, p, read, sign, submit)
}

// Status is an explicit verdict of the bound service authority.
// "unknown" is a real verdict only, never a fallback for a failed read.
type ServicePoint struct {
	Slot   string
	At     time.Time
	Status string
}

func PublishStatus(ctx context.Context, p metricwire.Pin,
	source Authority[ServicePoint], sign metricwire.Sign, submit Submit) error {
	if ctx == nil || source == nil {
		return Unavailable
	}
	switch p.Name {
	case "chat", "calls", "database", "r2", "sms", "email":
	default:
		return Unavailable
	}
	read := func(ctx context.Context) (metricwire.Observation, error) {
		w, x, err := source(ctx)
		if err != nil || ctx.Err() != nil || !w.single(p, x.At) || x.Slot != p.Name || !w.From.IsZero() {
			return metricwire.Observation{}, Unavailable
		}
		switch x.Status {
		case "ok", "warning", "down", "unknown":
			return metricwire.Observation{Measured: w.At, Status: x.Status}, nil
		default:
			return metricwire.Observation{}, Unavailable
		}
	}
	return Send(ctx, p, read, sign, submit)
}
