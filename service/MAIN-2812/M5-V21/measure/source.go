// Package measure is source-side only. No server, database, private keys,
// credentials, timers or owner permissions. A publisher never controls intake.
package measure

import (
	"context"
	"errors"
	"time"

	"ultratel.local/chat/internal/metricwire"
)

var Unavailable = errors.New("aggregate unavailable")

const Largest int64 = 9007199254740991

// The provider authenticates the read and guarantees a consistent snapshot.
// Expected is independent of iteration (never fill it from the count read).
// A completely observed empty snapshot is different from no observation.
type Window struct {
	Environment, Source string
	At                  time.Time
	Complete            bool
	Expected            int64
}

func (w Window) Valid(pin metricwire.Pin) bool {
	now := time.Now()
	return pin.Valid() && w.Environment == pin.Environment && w.Source == pin.Source && w.Complete && w.Expected >= 0 && w.Expected <= Largest && !w.At.IsZero() && w.At.Location() == time.UTC && w.At.Nanosecond()%1000 == 0 && !w.At.After(now) && now.Sub(w.At) <= pin.MaxAge
}

// The reader and its raw rows stay inside the source process. Require strict
// binary order, one row per key, bounded local work and an independent EOF.
// Close must certify the read completed on the same snapshot. An error from
// Open transfers no resource. The owner never receives any of these types.
type Rows[T any] interface {
	Next(context.Context) (T, bool, error)
	Close() error
}
type Open[T any] func(context.Context) (Window, Rows[T], error)
type Add[T any] func(time.Time, T) (int64, error)

func Sum[T any](ctx context.Context, pin metricwire.Pin, limit int64, open Open[T], add Add[T]) (metricwire.Observation, error) {
	var none metricwire.Observation
	if ctx.Err() != nil || open == nil || add == nil || limit < 1 || limit > Largest {
		return none, Unavailable
	}
	win, rows, err := open(ctx)
	if err != nil || rows == nil {
		return none, Unavailable
	}
	closed := false
	defer func() {
		if !closed {
			_ = rows.Close()
		}
	}()
	if !win.Valid(pin) || win.Expected > limit {
		return none, Unavailable
	}
	var total int64
	for n := int64(0); n < win.Expected; n++ {
		if ctx.Err() != nil {
			return none, Unavailable
		}
		v, ok, err := rows.Next(ctx)
		if err != nil || !ok || ctx.Err() != nil {
			return none, Unavailable
		}
		amount, err := add(win.At, v)
		if err != nil || amount < 0 || amount > Largest-total {
			return none, Unavailable
		}
		total += amount
	}
	if ctx.Err() != nil {
		return none, Unavailable
	}
	if _, more, err := rows.Next(ctx); err != nil || more {
		return none, Unavailable
	}
	closed = true
	if rows.Close() != nil || ctx.Err() != nil || !win.Valid(pin) {
		return none, Unavailable
	}
	return metricwire.Observation{Measured: win.At, Value: &total}, nil
}

// Submit is a privately provisioned transport bound to the source slot. Its
// return value is not evidence of persistence, owner display or job completion.
type Submit func(context.Context, string, []byte) error

func Send(ctx context.Context, pin metricwire.Pin, read metricwire.Observe, sign metricwire.Sign, submit Submit) error {
	if ctx.Err() != nil || submit == nil {
		return Unavailable
	}
	pub, err := metricwire.NewPublisher(pin, read, sign)
	if err != nil {
		return Unavailable
	}
	packet, err := pub.Publish(ctx)
	if err != nil || ctx.Err() != nil {
		return Unavailable
	}
	if submit(ctx, pin.Name, packet) != nil || ctx.Err() != nil {
		return Unavailable
	}
	return nil
}
