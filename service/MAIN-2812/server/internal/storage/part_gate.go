package storage

import (
	"time"

	c "ultratel.local/chat/internal/chatcore"
)

// PutPartWithCurrent is the guarded, synchronous counterpart to PutPart.
// Binding may suspend, so sample the caller's retained authority afterwards.
// The private adapter must still check the live lease at its atomic use.
func (g *PrivateGateway) PutPartWithCurrent(a c.Actor, room c.Room, o Object, num int, ttl time.Duration, current func() bool) error {
	if g == nil || current == nil || !current() || !freshActor(a) {
		return c.Denied
	}
	p, err := PutPart(a, room, o, g.binding.Zone, num, ttl)
	if err != nil {
		return err
	}
	if !g.bound() || !current() || !freshActor(a) || !p.Until.After(time.Now()) {
		return c.Denied
	}
	b := g.binding
	if g.adapter.Use(b.Environment, b.Bucket, b.Zone, p) != nil || !current() || !freshActor(a) || !p.Until.After(time.Now()) {
		return c.Denied
	}
	return nil
}
