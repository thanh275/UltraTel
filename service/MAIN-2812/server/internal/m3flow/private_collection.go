package m3flow

import (
	"reflect"
	"strings"

	c "ultratel.local/chat/internal/chatcore"
	s "ultratel.local/chat/internal/storage"
)

// PrivateCollectionIndex is trusted and scoped to the requested environment,
// zone and object ID. Each method locks the object and reference index, releases
// all locks and closes its transaction on every return, including failure.
// Writes must atomically revalidate the corresponding census and object state.
// MarkFenced commits a durable fence before external I/O. Any subsequent failure
// leaves it in force for retry. Only RecordAbsent commits confirmed absence.
type PrivateCollectionIndex interface {
	LockAndCensus(string) (s.Object, s.Census, error)
	MarkFenced(s.Object) error
	RecordAbsent(s.Object, s.Deletion) error
}

type privateCollector struct {
	index    PrivateCollectionIndex
	gateway  *s.PrivateGateway
	zone, id string
}

func (p privateCollector) matches(o s.Object) bool {
	return o.Zone == p.zone && o.ID == p.id
}

func (p privateCollector) LockAndCensus(id string) (s.Object, s.Census, error) {
	if id != p.id {
		return s.Object{}, s.Census{}, c.Stale
	}
	o, census, err := p.index.LockAndCensus(id)
	if err != nil || !p.matches(o) || census.Zone != p.zone || census.Object != p.id {
		return s.Object{}, s.Census{}, c.Stale
	}
	return o, census, nil
}

func (p privateCollector) MarkFenced(o s.Object) error {
	if !p.matches(o) {
		return c.Stale
	}
	return p.index.MarkFenced(o)
}

func (p privateCollector) RemoveVersion(o s.Object) (s.Deletion, error) {
	if !p.matches(o) {
		return s.Deletion{}, c.Stale
	}
	return p.gateway.RemoveVersion(o)
}

func (p privateCollector) RecordAbsent(o s.Object, d s.Deletion) error {
	if !p.matches(o) || d.Zone != p.zone || d.Object != p.id {
		return c.Stale
	}
	return p.index.RecordAbsent(o, d)
}

// CollectPrivate runs Collect with the approved private gateway and trusted index.
func CollectPrivate(env string, approved map[string]s.BucketConfig, adapter s.PrivateBucketAdapter, index PrivateCollectionIndex, id string) error {
	if index == nil || id == "" || strings.TrimSpace(id) != id {
		return c.Invalid
	}
	v := reflect.ValueOf(index)
	switch v.Kind() {
	case reflect.Chan, reflect.Func, reflect.Map, reflect.Ptr, reflect.Slice:
		if v.IsNil() {
			return c.Invalid
		}
	}
	zone := approved[env].Zone
	gateway, err := s.NewPrivateGateway(env, approved, adapter)
	if err != nil {
		return err
	}
	return Collect(privateCollector{index: index, gateway: gateway, zone: zone, id: id}, id)
}
