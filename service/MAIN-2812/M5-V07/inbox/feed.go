package inbox

import (
	"bytes"
	"context"
	"sync"
	"time"
	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/metricwire"
)

// Feed holds at most one verified packet per configured metric. No database,
// owner channel, signing capability, external I/O or unbounded backlog.
// Replace the instance when changing the trusted pin set; no in-place rotation.
type Feed struct {
	mu    sync.Mutex
	pins  map[string]metricwire.Pin
	slots map[string]sampleSlot
}
type sampleSlot struct {
	at     time.Time
	packet []byte
}

var _ SampleSource = (*Feed)(nil)

func (m *Meter) NewFeed() (*Feed, error) {
	if m == nil || m.store.DB == nil || len(m.pins) == 0 || len(m.pins) > len(metricwire.External()) {
		return nil, c.Unavailable
	}
	f := &Feed{pins: make(map[string]metricwire.Pin), slots: make(map[string]sampleSlot)}
	for name, p := range m.pins {
		if p.Name != name || p.Environment != m.store.Environment || !p.Valid() {
			return nil, c.Denied
		}
		p.Key = bytes.Clone(p.Key)
		f.pins[name] = p
	}
	return f, nil
}

// The operator binds this sink to the expected name, not a name from the frame.
// This result means buffered locally, not persisted or delivered to the owner.
func (f *Feed) Submit(ctx context.Context, name string, packet []byte) error {
	if f == nil || ctx.Err() != nil || len(name) > 96 || len(packet) == 0 || len(packet) > metricwire.MaxPacket {
		return c.Invalid
	}
	pin, ok := f.pins[name]
	if !ok {
		return c.Denied
	}
	raw := bytes.Clone(packet)
	e, err := metricwire.Open(pin, raw)
	if err != nil {
		return c.Denied
	}
	measured := e.Reading.Measured
	f.mu.Lock()
	defer f.mu.Unlock()
	now := time.Now()
	if ctx.Err() != nil || measured.After(now) || now.Sub(measured) > pin.MaxAge {
		return c.Unavailable
	}
	old, exists := f.slots[name]
	if exists && !measured.After(old.at) {
		if measured.Equal(old.at) && bytes.Equal(old.packet, raw) {
			return nil
		}
		return c.Stale
	}
	f.slots[name] = sampleSlot{at: measured, packet: raw}
	return nil
}

// Keep the exact bytes until superseded or expired. Reads are non-destructive:
// a failed DB commit may be retried without a fabricated new observation.
func (f *Feed) ReadSamples(ctx context.Context) (map[string][]byte, error) {
	if f == nil || len(f.pins) == 0 || ctx.Err() != nil {
		return nil, c.Unavailable
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	now := time.Now()
	out := make(map[string][]byte, len(f.slots))
	for name, s := range f.slots {
		if s.at.After(now) || now.Sub(s.at) > f.pins[name].MaxAge {
			delete(f.slots, name)
			continue
		}
		out[name] = bytes.Clone(s.packet)
	}
	return out, nil
}

// Only the provisioned D1 supervisor calls this. Check both pin sets before
// starting; Meter.record still re-verifies every packet at ingestion time.
func (m *Meter) RunFeed(ctx context.Context, cad Cadence, f *Feed, observe Observer) error {
	if m == nil || f == nil || len(f.pins) == 0 || len(m.pins) != len(f.pins) {
		return c.Invalid
	}
	for name, p := range m.pins {
		q, ok := f.pins[name]
		if !ok || p.Environment != q.Environment || p.Source != q.Source || p.Name != q.Name || p.MaxAge != q.MaxAge || !bytes.Equal(p.Key, q.Key) {
			return c.Denied
		}
	}
	return m.RunMetrics(ctx, cad, f, observe)
}
