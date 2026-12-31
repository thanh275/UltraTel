package host

import (
	"context"
	"regexp"
	"strconv"
	"strings"

	"ultratel.local/chat/internal/storage"
)

var r2Namespace = regexp.MustCompile(`^[0-9a-f]{64}$`)

// R2Layout is an authenticated immutable snapshot from the trusted ledger.
// Version is the exact allocated opaque version, including during upload.
// The ledger allocates a unique random 256-bit lowercase hex namespace for
// each (environment, object, upload, version) and never reuses it.
type R2Layout struct {
	Binding                            storage.BucketBinding
	Object, Upload, Version, Namespace string
	Cipher, Chunk                      int64
	Digests                            [][32]byte
	Fenced, Immutable                  bool
}

// part checks the layout and selected digest. Direct callers must use the
// immutable, detached manifest fully validated by r2Gateway.lock before I/O.
func (l R2Layout) part(n int) (string, int64, int64, [32]byte, error) {
	b := l.Binding
	if !b.Live || !b.Private || !b.CiphertextOnly || !l.Immutable ||
		!originEnvironment.MatchString(b.Environment) || !originEnvironment.MatchString(b.Zone) ||
		len(b.Bucket) < 3 || !originLabel.MatchString(b.Bucket) || strings.HasPrefix(b.Bucket, "xn--") ||
		strings.TrimSpace(l.Object) == "" || strings.TrimSpace(l.Upload) == "" || strings.TrimSpace(l.Version) == "" ||
		l.Object == "*" || l.Upload == "*" || l.Version == "*" || !r2Namespace.MatchString(l.Namespace) ||
		l.Cipher < 1 || l.Cipher > 1<<53-1 || l.Chunk < 192<<10 || l.Chunk > r2MaxPartSize ||
		len(l.Digests) < 1 || len(l.Digests) > 10000 || int64(len(l.Digests)) != 1+(l.Cipher-1)/l.Chunk ||
		n < 1 || n > len(l.Digests) {
		return "", 0, 0, [32]byte{}, errR2Part
	}
	if l.Digests[n-1] == ([32]byte{}) {
		return "", 0, 0, [32]byte{}, errR2Part
	}
	offset := int64(n-1) * l.Chunk
	key := "new/" + b.Environment + "/" + l.Namespace + "/" + strconv.Itoa(n)
	return key, offset, min(l.Chunk, l.Cipher-offset), l.Digests[n-1], nil
}

type R2Request struct {
	Binding                         storage.BucketBinding
	Action, Object, Upload, Version string
	Permit                          storage.Permit
	Offset, Count                   int64
}

type R2Lease struct {
	Layout     R2Layout
	Current    func() bool
	Release    func()
	Ciphertext func(context.Context) ([]byte, error)
	Handoff    func(context.Context) error
}

// R2Acquire must exclusively protect the exact request through Release and
// provide an immutable authenticated ledger snapshot under that lease. The
// authority must enforce revocation and fences throughout the lease, recheck
// them atomically at handoff and consume the exact applicable permit once
// before handing off data. No SQL lock may be held during external I/O.
// A partially acquired lease must return its Release callback even on error.
type R2Acquire func(context.Context, R2Request) (R2Lease, error)

type r2Gateway struct {
	life    context.Context
	config  R2Config
	acquire R2Acquire
}

func (g *r2Gateway) lock(ctx context.Context, req R2Request) (R2Lease, error) {
	if g == nil || g.acquire == nil || (g.life != nil && g.life.Err() != nil) ||
		req.Binding != g.config.Binding || strings.TrimSpace(req.Action) == "" || req.Action == "*" ||
		strings.TrimSpace(req.Object) == "" || req.Object == "*" ||
		(req.Upload == "" && req.Version == "") || req.Upload == "*" || req.Version == "*" ||
		(req.Upload != "" && strings.TrimSpace(req.Upload) == "") ||
		(req.Version != "" && strings.TrimSpace(req.Version) == "") || !g.config.current(ctx) {
		return R2Lease{}, errR2Part
	}
	lease, err := g.acquire(ctx, req)
	ok := false
	defer func() {
		if !ok && lease.Release != nil {
			lease.Release()
		}
	}()
	l := &lease.Layout
	if err != nil || lease.Release == nil || lease.Current == nil ||
		l.Binding != req.Binding || l.Object != req.Object ||
		(req.Upload != "" && l.Upload != req.Upload) || (req.Version != "" && l.Version != req.Version) ||
		l.Fenced != (req.Action == "DELETE" || req.Action == "ABORT") || len(l.Digests) > 10000 {
		return R2Lease{}, errR2Part
	}
	l.Digests = append([][32]byte(nil), l.Digests...)
	if _, _, _, _, err := l.part(1); err != nil {
		return R2Lease{}, errR2Part
	}
	// part(1) checked the structure and first digest of the detached copy.
	for _, digest := range l.Digests[1:] {
		if digest == ([32]byte{}) {
			return R2Lease{}, errR2Part
		}
	}
	if !lease.Current() || !g.config.current(ctx) || (g.life != nil && g.life.Err() != nil) {
		return R2Lease{}, errR2Part
	}
	ok = true
	return lease, nil
}
