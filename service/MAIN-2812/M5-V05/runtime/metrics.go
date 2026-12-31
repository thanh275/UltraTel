package m5runtime

import (
	"context"
	"time"
	"ultratel.local/chat/internal/admin"
	"ultratel.local/chat/internal/metricwire"
)

// A pin is provisioned independently per metric. It is never read from the
// envelope. Do not infer counts from another counter or missing telemetry.
type MetricPin = metricwire.Pin
type Reading = metricwire.Reading
type acceptedReading struct {
	point    Reading
	lifetime time.Duration
}

var _ admin.Measurements = acceptedReading{}

func (m acceptedReading) CurrentSample(env, name string, at time.Time) bool {
	v := m.point
	now := time.Now()
	return m.lifetime > 0 && v.Environment == env && v.Name == name &&
		at == v.Measured && at.Location() == time.UTC && !at.IsZero() &&
		at.Nanosecond()%1000 == 0 && !now.Before(at) && !now.After(at.Add(m.lifetime))
}

func (m acceptedReading) Read(ctx context.Context, env, name string) (time.Time, *int64, string, error) {
	v := m.point
	if ctx == nil || ctx.Err() != nil || !m.CurrentSample(env, name, v.Measured) {
		return time.Time{}, nil, "", unavailable
	}
	if v.Value != nil {
		n := *v.Value
		v.Value = &n
	}
	return v.Measured, v.Value, v.Status, nil
}

// Source and units for each individual metric must be reviewed before
// provisioning. PostgreSQL stores microseconds; refuse rounded timestamps.
func RecordMetric(ctx context.Context, s admin.Service, p MetricPin, v Reading, signature []byte) error {
	if ctx == nil || ctx.Err() != nil || p.Environment != s.Environment {
		return unavailable
	}
	if v.Value != nil {
		n := *v.Value
		v.Value = &n
	}
	if !metricwire.Verify(p, v, signature) || CheckDB(ctx, s, true) != nil {
		return unavailable
	}
	if s.Measure(ctx, acceptedReading{v, p.MaxAge}, v.Name) != nil {
		return unavailable
	}
	return nil
}

// CollectSnapshot returns the DB success count and stored external names.
// The transport must enforce the supplied byte limit before buffering a frame.
func CollectSnapshot(ctx context.Context, s admin.Service, location *time.Location, catalog map[string]MetricPin, read func(context.Context, string, string, int) ([]byte, error)) (int, []string, error) {
	names := metricwire.External()
	if ctx == nil || ctx.Err() != nil || location == nil || read == nil || len(catalog) != len(names) {
		return 0, nil, unavailable
	}
	pins := make([]MetricPin, len(names))
	for i, name := range names {
		p, ok := catalog[name]
		if !ok || p.Name != name || p.Environment != s.Environment || !p.Valid() {
			return 0, nil, unavailable
		}
		p.Key = append([]byte(nil), p.Key...)
		pins[i] = p
	}
	if ctx.Err() != nil {
		return 0, nil, unavailable
	}
	count, err := Collect(ctx, s, location)
	stored := make([]string, 0, len(names))
	for i, name := range names {
		if ctx.Err() != nil {
			return count, stored, unavailable
		}
		packet, e := read(ctx, s.Environment, name, metricwire.MaxPacket)
		if ctx.Err() != nil {
			return count, stored, unavailable
		}
		if e != nil || len(packet) == 0 || len(packet) > metricwire.MaxPacket {
			continue
		}
		envelope, e := metricwire.Open(pins[i], packet)
		if e != nil {
			continue
		}
		if ctx.Err() != nil {
			return count, stored, unavailable
		}
		if RecordMetric(ctx, s, pins[i], envelope.Reading, envelope.Signature) == nil {
			stored = append(stored, name)
		}
	}
	if err != nil || len(stored) != len(names) || ctx.Err() != nil {
		return count, stored, unavailable
	}
	return count, stored, nil
}
