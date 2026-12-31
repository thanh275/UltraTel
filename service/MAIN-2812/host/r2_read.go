package host

import (
	"context"
	"strings"
	"time"

	"ultratel.local/chat/internal/storage"
)

var _ storage.CipherRange = (*r2Gateway)(nil)

func (g *r2Gateway) ReadCipherRange(ctx context.Context, binding storage.BucketBinding, object, version string, offset int64, dst []byte) (storage.RangeEvidence, error) {
	const block = 192 << 10
	const maxSize = 1<<53 - 1
	clear(dst)
	count := int64(len(dst))
	if g == nil || g.life == nil || g.life.Err() != nil || ctx == nil || ctx.Err() != nil ||
		binding != g.config.Binding || strings.TrimSpace(binding.Zone) == "" ||
		strings.TrimSpace(object) == "" || strings.TrimSpace(version) == "" ||
		offset < 0 || offset%block != 0 || count == 0 || count > block || offset > maxSize-count {
		return storage.RangeEvidence{}, errR2Part
	}
	deadline, bounded := ctx.Deadline()
	if remaining := time.Until(deadline); !bounded || remaining <= 0 || remaining > 5*time.Minute {
		return storage.RangeEvidence{}, errR2Part
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(g.life, cancel)
	defer stop()

	lease, err := g.lock(ctx, R2Request{
		Binding: binding, Action: "READ", Object: object, Version: version,
		Offset: offset, Count: count,
	})
	if err != nil {
		return storage.RangeEvidence{}, errR2Part
	}
	defer lease.Release()
	layout := lease.Layout
	config := g.config
	current := config.Current
	config.Current = func(callCtx context.Context, b storage.BucketBinding) bool {
		return b == binding && ctx.Err() == nil && g.life.Err() == nil && lease.Current() &&
			current(callCtx, b) && lease.Current() && g.life.Err() == nil && ctx.Err() == nil
	}
	if layout.Cipher <= offset || layout.Cipher > maxSize || count != min(int64(block), layout.Cipher-offset) ||
		!config.current(ctx) {
		return storage.RangeEvidence{}, errR2Part
	}

	scratch := make([]byte, len(dst))
	defer clear(scratch)
	end := offset + count
	written := 0
	for n := int(offset/layout.Chunk) + 1; n <= int((end-1)/layout.Chunk)+1; n++ {
		key, start, size, digest, err := layout.part(n)
		if err != nil || !config.current(ctx) {
			return storage.RangeEvidence{}, errR2Part
		}
		body, err := config.getPart(ctx, key, size, digest)
		if err != nil || int64(len(body)) != size || !config.current(ctx) {
			clear(body)
			return storage.RangeEvidence{}, errR2Part
		}
		lo, hi := max(offset, start)-start, min(end, start+size)-start
		written += copy(scratch[written:], body[lo:hi])
		clear(body)
	}
	if written != len(dst) || !config.current(ctx) {
		return storage.RangeEvidence{}, errR2Part
	}
	copied := copy(dst, scratch)
	if copied != written || !config.current(ctx) {
		clear(dst)
		return storage.RangeEvidence{}, errR2Part
	}
	return storage.RangeEvidence{
		Binding: layout.Binding, Object: layout.Object, Version: layout.Version,
		Offset: offset, Total: layout.Cipher, Count: copied,
	}, nil
}
