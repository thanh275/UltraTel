package storage

import (
	"reflect"
	"strings"
	"time"

	c "ultratel.local/chat/internal/chatcore"
	m "ultratel.local/chat/internal/messages"
)

type BucketConfig struct {
	Bucket, Zone string
}

type BucketBinding struct {
	Environment, Bucket, Zone    string
	Live, Private, CiphertextOnly bool
}

// PrivateBucketAdapter is trusted deployment infrastructure. Public access and
// public URLs are forbidden. Each action must atomically recheck the live
// binding, applicable leases, revocation and fences against authoritative state.
// Use consumes the exact permit synchronously without retaining or exporting it.
// Inventory must verify ciphertext parts and immutable version evidence.
// Removal must verify the fence and report freshly observed absence and closure.
type PrivateBucketAdapter interface {
	Binding(environment, bucket, zone string) (BucketBinding, error)
	Use(environment, bucket, zone string, p Permit) error
	Inventory(environment, bucket, zone, object, upload string) (Evidence, error)
	AbortUpload(environment, bucket, zone, object, upload string) (Deletion, error)
	DeleteVersion(environment, bucket, zone, object, version, upload string) (Deletion, error)
}

type PrivateGateway struct {
	binding BucketBinding
	adapter PrivateBucketAdapter
}

func NewPrivateGateway(environment string, approved map[string]BucketConfig, adapter PrivateBucketAdapter) (*PrivateGateway, error) {
	cfg, ok := approved[environment]
	if !ok || adapter == nil {
		return nil, c.Invalid
	}
	v := reflect.ValueOf(adapter)
	switch v.Kind() {
	case reflect.Chan, reflect.Func, reflect.Map, reflect.Ptr, reflect.Slice:
		if v.IsNil() {
			return nil, c.Invalid
		}
	}
	buckets, zones := make(map[string]bool), make(map[string]bool)
	for env, entry := range approved {
		if strings.TrimSpace(env) == "" || strings.TrimSpace(entry.Bucket) == "" || strings.TrimSpace(entry.Zone) == "" ||
			env != strings.TrimSpace(env) || entry.Bucket != strings.TrimSpace(entry.Bucket) || entry.Zone != strings.TrimSpace(entry.Zone) ||
			buckets[entry.Bucket] || zones[entry.Zone] {
			return nil, c.Invalid
		}
		buckets[entry.Bucket], zones[entry.Zone] = true, true
	}
	g := &PrivateGateway{
		binding: BucketBinding{
			Environment: environment, Bucket: cfg.Bucket, Zone: cfg.Zone,
			Live: true, Private: true, CiphertextOnly: true,
		},
		adapter: adapter,
	}
	if !g.bound() {
		return nil, c.Denied
	}
	return g, nil
}

func (g *PrivateGateway) bound() bool {
	if g == nil || g.adapter == nil {
		return false
	}
	b := g.binding
	live, err := g.adapter.Binding(b.Environment, b.Bucket, b.Zone)
	return err == nil && live == b
}

// Allow one second for local dispatch. Check ticket validity at the current
// instant while preserving the original actor time for permit TTL calculation.
func freshActor(a c.Actor) bool {
	now := time.Now()
	if a.At.IsZero() || a.At.After(now) || now.Sub(a.At) > time.Second {
		return false
	}
	a.At = now
	return a.Authorize() == nil
}

func (g *PrivateGateway) use(a c.Actor, p Permit) error {
	if !g.bound() || !freshActor(a) || !p.Until.After(time.Now()) {
		return c.Denied
	}
	b := g.binding
	if err := g.adapter.Use(b.Environment, b.Bucket, b.Zone, p); err != nil {
		return c.Denied
	}
	return nil
}

func (g *PrivateGateway) Get(a c.Actor, room c.Room, msg m.Message, ref Ref, grant Grant, o Object, ttl time.Duration) error {
	if g == nil || !freshActor(a) {
		return c.Denied
	}
	p, err := AuthorizeObject(a, room, msg, ref, grant, o, g.binding.Zone, ttl)
	if err != nil {
		return err
	}
	return g.use(a, p)
}

func (g *PrivateGateway) PutPart(a c.Actor, room c.Room, o Object, num int, ttl time.Duration) error {
	if g == nil || !freshActor(a) {
		return c.Denied
	}
	p, err := PutPart(a, room, o, g.binding.Zone, num, ttl)
	if err != nil {
		return err
	}
	return g.use(a, p)
}

func (g *PrivateGateway) StageComplete(a c.Actor, room c.Room, o Object) (Object, error) {
	if g == nil || !freshActor(a) {
		return Object{}, c.Denied
	}
	b := g.binding
	if _, err := Begin(a, room, o, b.Zone); err != nil {
		return Object{}, err
	}
	if !g.bound() || !freshActor(a) || !o.Expires.After(time.Now()) {
		return Object{}, c.Denied
	}
	evidence, err := g.adapter.Inventory(b.Environment, b.Bucket, b.Zone, o.ID, o.Upload)
	if err != nil || !freshActor(a) || !o.Expires.After(time.Now()) {
		return Object{}, c.Stale
	}
	return Complete(a, room, o, b.Zone, evidence)
}

// RemoveVersion runs under m3flow.Collect's object and reference locks.
// Collect owns Fence, the post-removal Census and Confirm.
func (g *PrivateGateway) RemoveVersion(o Object) (Deletion, error) {
	if g == nil || !o.Fenced || o.Deleted || o.Zone != g.binding.Zone || o.ID == "" || o.Upload == "" ||
		o.Ready != (o.Version != "") || o.Expires.IsZero() || o.Expires.After(time.Now()) {
		return Deletion{}, c.Stale
	}
	if !g.bound() {
		return Deletion{}, c.Denied
	}
	b := g.binding
	started := time.Now()
	var d Deletion
	var err error
	if o.Ready {
		d, err = g.adapter.DeleteVersion(b.Environment, b.Bucket, b.Zone, o.ID, o.Version, o.Upload)
	} else {
		d, err = g.adapter.AbortUpload(b.Environment, b.Bucket, b.Zone, o.ID, o.Upload)
	}
	if err != nil || d.Zone != b.Zone || d.Object != o.ID || d.Version != o.Version || d.Upload != o.Upload ||
		!d.Absent || !d.MultipartClosed || d.Checked.Before(started) || d.Checked.After(time.Now()) {
		return Deletion{}, c.Stale
	}
	return d, nil
}
