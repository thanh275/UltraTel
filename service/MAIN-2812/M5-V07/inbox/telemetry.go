// Private D1 intake. No HTTP route, listener, scheduler or credential source.
package inbox

import (
	"bytes"
	"context"
	"time"
	"ultratel.local/chat/internal/admin"
	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/metricwire"
	r "ultratel.local/chat/m5runtime"
)

// Only the already provisioned private supervisor owns this value. The source
// of a sample supplies bytes, not the DB, environment, age limit, or verification key.
type Meter struct {
	store admin.Service
	zone  *time.Location
	pins  map[string]r.MetricPin
}

type MeterResult struct {
	LocalCommitted        int
	Recorded, Unavailable []string
}

type signedSample = metricwire.Envelope

func externalNames() [17]string { return metricwire.External() }

// Run inside the private D1 process, never on the public policy or relay pool.
// No owner session, MFA capability, invitation access or directory crosses over.
func NewMeter(ctx context.Context, owner r.Channel, zone *time.Location, provisioned []r.MetricPin) (*Meter, error) {
	s := owner.Service
	if ctx.Err() != nil || s.Auth == nil || s.Trust == nil || s.Fences == nil || s.DB == nil || !token.MatchString(s.Owner) || !token.MatchString(s.Environment) || !sha.MatchString(s.MacSHA256) || len(provisioned) > len(externalNames()) {
		return nil, c.Denied
	}
	allowed := make(map[string]bool)
	for _, n := range externalNames() {
		allowed[n] = true
	}
	pins := make(map[string]r.MetricPin)
	for _, p := range provisioned {
		if !allowed[p.Name] || p.Environment != s.Environment || !p.Valid() {
			return nil, c.Denied
		}
		delete(allowed, p.Name)
		p.Key = bytes.Clone(p.Key)
		pins[p.Name] = p
	}
	if preflight(ctx, owner, true) != nil {
		return nil, c.Unavailable
	}
	return &Meter{store: admin.Service{DB: s.DB, Environment: s.Environment}, zone: zone, pins: pins}, nil
}

// Require one compact encoding, including UTC and exact field spelling. Unknown,
// repeated, trailing or noncanonical fields cannot be signed for a different slot.
func (m *Meter) record(ctx context.Context, name string, packet []byte) error {
	pin, ok := m.pins[name]
	if !ok || ctx.Err() != nil || pin.Name != name {
		return c.Unavailable
	}
	var v signedSample
	v, err := metricwire.Open(pin, packet)
	if err != nil {
		return c.Denied
	}
	return r.RecordMetric(ctx, m.store, pin, v.Reading, v.Signature)
}

// Each metric has its own transaction. This is not a single coherent timestamp.
// Only the caller's already bounded local receive buffer may be passed in. Never
// re-label a rejected or missing reading as zero, OK, or a fresh measurement.
func (m *Meter) Ingest(ctx context.Context, packets map[string][]byte) (MeterResult, error) {
	var out MeterResult
	if m == nil || m.store.DB == nil || ctx == nil || ctx.Err() != nil || len(packets) > len(externalNames()) {
		return out, c.Unavailable
	}
	allowed := make(map[string]bool)
	for _, name := range externalNames() {
		allowed[name] = true
	}
	for name := range packets {
		if !allowed[name] {
			return out, c.Invalid
		}
	}
	if len(m.pins) == len(externalNames()) && m.zone != nil {
		read := func(one context.Context, env, name string, limit int) ([]byte, error) {
			if one == nil || one.Err() != nil || ctx.Err() != nil || env != m.store.Environment || !allowed[name] {
				return nil, c.Unavailable
			}
			packet := packets[name]
			if len(packet) == 0 || len(packet) > limit || len(packet) > metricwire.MaxPacket {
				return nil, c.Unavailable
			}
			return packet, nil
		}
		n, stored, err := r.CollectSnapshot(ctx, m.store, m.zone, m.pins, read)
		out.LocalCommitted = n
		recorded := make(map[string]bool)
		for _, name := range stored {
			if allowed[name] {
				recorded[name] = true
			}
		}
		for _, name := range externalNames() {
			if recorded[name] {
				out.Recorded = append(out.Recorded, name)
			} else {
				out.Unavailable = append(out.Unavailable, name)
			}
		}
		if ctx.Err() != nil || err != nil || n != 3 || len(stored) != len(externalNames()) || len(recorded) != len(externalNames()) {
			return out, c.Unavailable
		}
		return out, nil
	}
	n, err := r.Collect(ctx, m.store, m.zone)
	out.LocalCommitted = n
	for _, name := range externalNames() {
		if m.record(ctx, name, packets[name]) != nil {
			out.Unavailable = append(out.Unavailable, name)
			continue
		}
		out.Recorded = append(out.Recorded, name)
	}
	if ctx.Err() != nil || err != nil || n != 3 || len(out.Unavailable) > 0 {
		return out, c.Unavailable
	}
	return out, nil
}
