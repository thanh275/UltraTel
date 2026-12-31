package metricwire

import (
	"bytes"
	"context"
	"encoding/json"
	"time"
)

// Source-side only. The operator binds exactly one approved aggregate and its
// unit, clock, environment and signing capability. The receiver has none of
// these callbacks. Never serve either callback through the admin HTTP API.
type Observation struct {
	Measured time.Time
	Value    *int64
	Status   string
}
type Observe func(context.Context) (Observation, error)
type Sign func(context.Context, []byte) ([]byte, error)
type Publisher struct {
	pin  Pin
	read Observe
	sign Sign
}

func NewPublisher(pin Pin, read Observe, sign Sign) (*Publisher, error) {
	if !pin.Valid() || read == nil || sign == nil {
		return nil, rejected
	}
	pin.Key = bytes.Clone(pin.Key)
	return &Publisher{pin: pin, read: read, sign: sign}, nil
}

// Publish does not replace a measurement time with a send time. A read error
// does not become a status (including "unknown"), zero or an inferred count.
func (p *Publisher) Publish(ctx context.Context) ([]byte, error) {
	if p == nil || p.read == nil || p.sign == nil || ctx.Err() != nil {
		return nil, rejected
	}
	sample, err := p.read(ctx)
	if err != nil || ctx.Err() != nil {
		return nil, rejected
	}
	v := Reading{Domain: domain, Environment: p.pin.Environment, Source: p.pin.Source, Name: p.pin.Name, Measured: sample.Measured.UTC(), Status: sample.Status}
	if sample.Value != nil {
		n := *sample.Value
		v.Value = &n
	}
	if !v.matches(p.pin, time.Now()) {
		return nil, rejected
	}
	data, err := json.Marshal(v)
	if err != nil {
		return nil, rejected
	}
	signature, err := p.sign(ctx, data)
	if err != nil || ctx.Err() != nil || !Verify(p.pin, v, signature) {
		return nil, rejected
	}
	packet, err := json.Marshal(Envelope{Reading: v, Signature: signature})
	if err != nil || len(packet) > MaxPacket || ctx.Err() != nil {
		return nil, rejected
	}
	return packet, nil
}
