package host

import (
	"context"
	"maps"
	"sync"

	"ultratel.local/chat/internal/m3flow"
	"ultratel.local/chat/internal/storage"
	r "ultratel.local/chat/m5runtime"
)

var (
	_ storage.PrivateBucketAdapter = (*R2Private)(nil)
	_ storage.CipherRange          = (*R2Private)(nil)
)

type FileService struct {
	mu          sync.Mutex
	bound       bool
	life        context.Context
	adapter     *R2Private
	gateway     *storage.PrivateGateway
	environment string
	zone        string
	approved    map[string]storage.BucketConfig
}

func NewFileService(ctx context.Context, cfg R2Config, approved map[string]storage.BucketConfig, acquire R2Acquire) (*FileService, error) {
	if ownerNil(ctx) || ctx.Done() == nil || ctx.Err() != nil || len(approved) == 0 ||
		cfg.Current == nil || cfg.Fetch == nil || acquire == nil {
		return nil, errR2Part
	}
	scope := maps.Clone(approved)
	b := cfg.Binding
	entry, ok := scope[b.Environment]
	if !ok || entry.Bucket != b.Bucket || entry.Zone != b.Zone {
		return nil, errR2Part
	}
	adapter, err := NewR2Private(ctx, cfg, acquire)
	if err != nil {
		return nil, err
	}
	gateway, err := storage.NewPrivateGateway(b.Environment, scope, adapter)
	if err != nil {
		return nil, err
	}
	s := &FileService{
		life: ctx, adapter: adapter, gateway: gateway,
		environment: b.Environment, zone: b.Zone, approved: scope,
	}
	if !s.current() {
		return nil, errR2Part
	}
	return s, nil
}

func (s *FileService) current() bool {
	if s == nil || ownerNil(s.life) || s.life.Done() == nil || s.life.Err() != nil ||
		s.adapter == nil || s.adapter.r2Gateway == nil || s.gateway == nil {
		return false
	}
	entry, ok := s.approved[s.environment]
	b := s.adapter.config.Binding
	return ok && b.Environment == s.environment && b.Bucket == entry.Bucket &&
		b.Zone == s.zone && entry.Zone == s.zone &&
		s.gateway.BoundFor(s.environment, s.zone) && s.life.Err() == nil
}

// Prepare must be called by the issuer after pre-authorization, outside SQL
// and before finishObject. The session and finish guards remain mandatory.
func (s *FileService) Prepare(ctx context.Context, object, upload string) error {
	if ownerNil(ctx) || ctx.Err() != nil || !s.current() {
		return errR2Part
	}
	return s.adapter.Prepare(ctx, object, upload)
}

func (s *FileService) Collect(index m3flow.PrivateCollectionIndex, id string) error {
	if ownerNil(index) || !s.current() {
		return errR2Part
	}
	return m3flow.CollectPrivate(s.environment, s.approved, s.adapter, index, id)
}

func (s *FileService) Bind(environment string, services *r.ChatServices, finish m3flow.FinishSnapshot) error {
	if s == nil || services == nil || finish == nil || environment != s.environment {
		return errR2Part
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.bound || services.Gateway != nil || services.Zone != "" || services.Finish != nil || !s.current() {
		return errR2Part
	}
	services.Gateway, services.Zone, services.Finish = s.gateway, s.zone, finish
	s.bound = true
	return nil
}
