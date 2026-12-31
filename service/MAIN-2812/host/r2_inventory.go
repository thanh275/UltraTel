package host

import (
	"context"
	"crypto/sha256"
	"reflect"
	"sync"
	"time"

	"ultratel.local/chat/internal/storage"
)

type r2Receipt struct {
	layout  R2Layout
	expires time.Time
}

type R2Private struct {
	*r2Gateway
	mu    sync.Mutex
	cache map[[2]string]r2Receipt
}

func NewR2Private(life context.Context, cfg R2Config, acquire R2Acquire) (*R2Private, error) {
	if life == nil || life.Done() == nil || life.Err() != nil || acquire == nil {
		return nil, errR2Part
	}
	ctx, cancel := context.WithTimeout(life, 750*time.Millisecond)
	defer cancel()
	if !cfg.current(ctx) || life.Err() != nil {
		return nil, errR2Part
	}
	return &R2Private{
		r2Gateway: &r2Gateway{life: life, config: cfg, acquire: acquire},
		cache:     make(map[[2]string]r2Receipt),
	}, nil
}

// Prepare verifies every ciphertext part before GuardFinish enters its local path.
func (s *R2Private) Prepare(ctx context.Context, object, upload string) error {
	if s == nil || s.r2Gateway == nil || s.life == nil || s.life.Err() != nil || ctx == nil || ctx.Err() != nil {
		return errR2Part
	}
	deadline, ok := ctx.Deadline()
	remaining := time.Until(deadline)
	if !ok || remaining <= 0 || remaining > 30*time.Minute {
		return errR2Part
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(s.life, cancel)
	defer stop()
	lease, err := s.lock(ctx, R2Request{Binding: s.config.Binding, Action: "VERIFY", Object: object, Upload: upload})
	if err != nil {
		return errR2Part
	}
	defer lease.Release()
	pair := [2]string{object, upload}
	s.mu.Lock()
	delete(s.cache, pair)
	s.mu.Unlock()
	l := lease.Layout
	for i := range l.Digests {
		key, _, size, digest, err := l.part(i + 1)
		if err != nil || s.life.Err() != nil || !lease.Current() || !s.config.current(ctx) {
			return errR2Part
		}
		body, err := s.config.getPart(ctx, key, size, digest)
		verified := err == nil && int64(len(body)) == size && sha256.Sum256(body) == digest
		clear(body)
		if !verified || !lease.Current() || !s.config.current(ctx) || s.life.Err() != nil || ctx.Err() != nil {
			return errR2Part
		}
	}
	// lock already detached the digest slice from the ledger snapshot.
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	for k, receipt := range s.cache {
		if !now.Before(receipt.expires) {
			delete(s.cache, k)
		}
	}
	if len(s.cache) >= 32 || s.cache == nil || ctx.Err() != nil || s.life.Err() != nil || !now.Before(deadline) {
		return errR2Part
	}
	s.cache[pair] = r2Receipt{layout: l, expires: now.Add(90 * time.Second)}
	return nil
}

// Inventory consumes a single verified receipt under a fresh local ledger lease.
func (s *R2Private) Inventory(env, bucket, zone, object, upload string) (storage.Evidence, error) {
	if s == nil || s.r2Gateway == nil || s.life == nil || s.life.Err() != nil {
		return storage.Evidence{}, errR2Part
	}
	b := s.config.Binding
	if env != b.Environment || bucket != b.Bucket || zone != b.Zone {
		return storage.Evidence{}, errR2Part
	}
	ctx, cancel := context.WithTimeout(s.life, 750*time.Millisecond)
	defer cancel()
	lease, err := s.lock(ctx, R2Request{Binding: b, Action: "INVENTORY", Object: object, Upload: upload})
	if err != nil {
		return storage.Evidence{}, errR2Part
	}
	defer lease.Release()
	pair := [2]string{object, upload}
	s.mu.Lock()
	receipt, ok := s.cache[pair]
	delete(s.cache, pair)
	s.mu.Unlock()
	l := lease.Layout
	if !ok || !time.Now().Before(receipt.expires) || !reflect.DeepEqual(receipt.layout, l) {
		return storage.Evidence{}, errR2Part
	}
	evidence := storage.Evidence{
		Zone: l.Binding.Zone, Object: l.Object, Upload: l.Upload, Version: l.Version,
		Cipher: l.Cipher, Integrity: true, Immutable: l.Immutable,
		Parts: make([]storage.Part, len(l.Digests)),
	}
	for i := range evidence.Parts {
		offset := int64(i) * l.Chunk
		evidence.Parts[i] = storage.Part{
			Number: i + 1, Offset: offset, Bytes: min(l.Chunk, l.Cipher-offset), Verified: true,
		}
	}
	if !lease.Current() || !s.config.current(ctx) || s.life.Err() != nil || ctx.Err() != nil || !time.Now().Before(receipt.expires) {
		return storage.Evidence{}, errR2Part
	}
	return evidence, nil
}
