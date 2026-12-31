package storage

import (
	"context"
	"strings"
	"time"

	c "ultratel.local/chat/internal/chatcore"
)

// CipherRange reads only the exact immutable ciphertext range from the live
// private binding. It must not retain dst or use a public URL or fallback.
type CipherRange interface {
	ReadCipherRange(ctx context.Context, binding BucketBinding, object, version string, offset int64, dst []byte) (RangeEvidence, error)
}

// RangeEvidence reports the binding, immutable object size and range actually
// observed by the private store. Count is the number of bytes written to dst.
type RangeEvidence struct {
	Binding         BucketBinding
	Object, Version string
	Offset, Total   int64
	Count           int
}

func (g *PrivateGateway) BoundFor(environment, zone string) bool {
	if g == nil {
		return false
	}
	b := g.binding
	return b.Environment == environment && b.Zone == zone &&
		strings.TrimSpace(environment) != "" && strings.TrimSpace(zone) != "" &&
		strings.TrimSpace(b.Bucket) != "" && b.Live && b.Private && b.CiphertextOnly && g.bound()
}

func liveRangeContext(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	deadline, ok := ctx.Deadline()
	remaining := time.Until(deadline)
	return ok && remaining > 0 && remaining <= 5*time.Minute && ctx.Err() == nil
}

// FetchSealed runs between the lease flow's authorization transactions, with
// no SQL locks held. Only verified ciphertext is copied to the caller.
func (g *PrivateGateway) FetchSealed(ctx context.Context, zone, object, version string, offset int64, dst []byte) (int, error) {
	const block = 192 * 1024
	const maxSize = 1<<53 - 1
	clear(dst)
	if g == nil || !liveRangeContext(ctx) || strings.TrimSpace(zone) == "" ||
		zone != g.binding.Zone || strings.TrimSpace(object) == "" || strings.TrimSpace(version) == "" ||
		offset < 0 || offset%block != 0 || len(dst) == 0 || len(dst) > block ||
		offset > maxSize-int64(len(dst)) {
		return 0, c.Denied
	}
	reader, ok := g.adapter.(CipherRange)
	b := g.binding
	if !ok || !g.BoundFor(b.Environment, zone) || !liveRangeContext(ctx) {
		return 0, c.Denied
	}
	scratch := make([]byte, len(dst))
	defer clear(scratch)
	e, err := reader.ReadCipherRange(ctx, b, object, version, offset, scratch)
	if err != nil || e.Binding != b || e.Object != object || e.Version != version ||
		e.Offset != offset || e.Total <= offset || e.Total > maxSize || e.Count != len(dst) ||
		int64(len(dst)) != min(int64(block), e.Total-offset) || !liveRangeContext(ctx) ||
		g.binding != b || !g.bound() || !liveRangeContext(ctx) {
		return 0, c.Denied
	}
	return copy(dst, scratch), nil
}
