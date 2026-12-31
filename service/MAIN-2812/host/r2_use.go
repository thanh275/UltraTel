package host

import (
	"bytes"
	"context"
	"crypto/sha256"
	"strings"
	"time"

	"ultratel.local/chat/internal/storage"
)

func (g *r2Gateway) Binding(environment, bucket, zone string) (storage.BucketBinding, error) {
	if g == nil || g.life == nil || g.life.Err() != nil {
		return storage.BucketBinding{}, errR2Part
	}
	b := g.config.Binding
	ctx, cancel := context.WithTimeout(g.life, 30*time.Second)
	defer cancel()
	if b.Environment != environment || b.Bucket != bucket || b.Zone != zone ||
		!g.config.current(ctx) || g.life.Err() != nil {
		return storage.BucketBinding{}, errR2Part
	}
	return b, nil
}

func (g *r2Gateway) Use(environment, bucket, zone string, p storage.Permit) error {
	now := time.Now()
	canonical := func(s string) bool {
		return s != "" && s != "*" && strings.TrimSpace(s) == s
	}
	if g == nil || g.life == nil || g.life.Err() != nil || !p.Viewer.Valid() ||
		!canonical(p.Session) || !canonical(p.Device) || p.Epoch == 0 ||
		!canonical(p.Zone) || p.Zone != zone || !canonical(p.Object) || !canonical(p.Version) ||
		p.Bytes <= 0 || !p.Until.After(now) || p.Until.After(now.Add(5*time.Minute)) {
		return errR2Part
	}
	config := g.config
	b := config.Binding
	if b.Environment != environment || b.Bucket != bucket || b.Zone != zone {
		return errR2Part
	}
	req := R2Request{Binding: b, Action: p.Method, Object: p.Object, Permit: p, Offset: p.Offset, Count: p.Bytes}
	switch p.Method {
	case "GET":
		if !canonical(p.Reference) || p.ReferenceVersion == 0 || p.RoomVersion == 0 || p.Offset != 0 || p.Part != 0 {
			return errR2Part
		}
		req.Version = p.Version
	case "PUT":
		if p.Reference != "" || p.ReferenceVersion != 0 || p.RoomVersion != 0 ||
			p.Part < 1 || p.Part > 10000 || p.Offset < 0 || p.Bytes > r2MaxPartSize {
			return errR2Part
		}
		req.Upload = p.Version
	default:
		return errR2Part
	}
	deadline := now.Add(30 * time.Second)
	if p.Until.Before(deadline) {
		deadline = p.Until
	}
	ctx, cancel := context.WithDeadline(g.life, deadline)
	defer cancel()
	lease, err := g.lock(ctx, req)
	if err != nil {
		return errR2Part
	}
	defer lease.Release()
	deadline, _ = ctx.Deadline()
	live := func() bool {
		return ctx.Err() == nil && g.life.Err() == nil && time.Now().Before(deadline) && time.Now().Before(p.Until)
	}
	current := config.Current
	config.Current = func(c context.Context, binding storage.BucketBinding) bool {
		return binding == b && live() && lease.Current() && live() &&
			current(c, binding) && live() && lease.Current() && live()
	}
	layout := lease.Layout
	if p.Method == "GET" {
		if lease.Handoff == nil || p.Bytes != layout.Cipher || !config.current(ctx) {
			return errR2Part
		}
		err := lease.Handoff(ctx)
		if !config.current(ctx) || err != nil {
			return errR2Part
		}
		return nil
	}
	key, offset, size, digest, err := layout.part(p.Part)
	if err != nil || lease.Ciphertext == nil || p.Offset != offset || p.Bytes != size || !config.current(ctx) {
		return errR2Part
	}
	body, err := lease.Ciphertext(ctx)
	if !config.current(ctx) || err != nil || int64(len(body)) != size {
		return errR2Part
	}
	snapshot := bytes.Clone(body)
	defer clear(snapshot)
	if sha256.Sum256(snapshot) != digest || !config.current(ctx) {
		return errR2Part
	}
	err = config.putPart(ctx, key, snapshot, digest)
	if !config.current(ctx) || err != nil {
		return errR2Part
	}
	return nil
}
