package host

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"time"
)

// SignedSource is supplied by an independent trusted supervisor. Callbacks
// must be nonreentrant. Now and Current must consult authoritative time and
// release state. On authority loss the supervisor must synchronously close
// Revoked to broadcast invalidation. Open must honor cancellation and return
// a finite pipe satisfying ReadDelivery's close contract. Callbacks must clean
// up partial or unreturned resources unless ownership is explicitly returned.
// Acquire borrows the input and catalog bytes and must copy any it retains
// before returning. SignedProvision freezes pins and enforces single use.
type SignedSource struct {
	Pins    ReleasePins
	Open    func(context.Context) (io.ReadCloser, error)
	Now     func() time.Time
	Current func(ReleaseManifest) bool
	Revoked <-chan struct{}
	Acquire func(context.Context, ReleaseManifest, []byte, []byte) (Deployment, error)
}

type releaseInputReader struct {
	io.ReadCloser
	valid func() bool
}

func (r releaseInputReader) Read(p []byte) (int, error) {
	if !r.valid() {
		return 0, errInvalidRelease
	}
	n, err := r.ReadCloser.Read(p)
	if !r.valid() {
		return 0, errInvalidRelease
	}
	return n, err
}

// verifiedInput transfers the verified delivery to the caller for clearing.
// It neither checks live release authority nor acquires a deployment.
func (s SignedSource) verifiedInput(parent context.Context) (manifest ReleaseManifest, delivery ReleaseDelivery, verified time.Time, err error) {
	var d ReleaseDelivery
	var handle io.ReadCloser
	defer func() {
		failed := recover() != nil || err != nil
		if !ownerNil(handle) {
			closeDelivery(handle)
			failed = true
		}
		if failed {
			d.Clear()
			manifest, delivery, verified, err = ReleaseManifest{}, ReleaseDelivery{}, time.Time{}, errInvalidRelease
		}
	}()
	if ownerNil(parent) || parent.Err() != nil || s.Open == nil || s.Now == nil || s.Revoked == nil {
		return ReleaseManifest{}, ReleaseDelivery{}, time.Time{}, errInvalidRelease
	}
	ctx, cancel := context.WithTimeout(parent, 20*time.Second)
	defer cancel()
	deadline, ok := ctx.Deadline()
	live := func() bool {
		select {
		case <-s.Revoked:
			return false
		default:
			return ok && ctx.Err() == nil && parent.Err() == nil && time.Now().Before(deadline)
		}
	}
	var last time.Time
	valid := func() bool {
		if !live() {
			return false
		}
		now := s.Now()
		if now.Location() != time.UTC || now.IsZero() || now.Before(last) || !live() {
			return false
		}
		last = now
		return true
	}
	if !valid() {
		return ReleaseManifest{}, ReleaseDelivery{}, time.Time{}, errInvalidRelease
	}
	go func() {
		select {
		case <-s.Revoked:
			cancel()
		case <-ctx.Done():
		}
	}()
	handle, err = s.Open(ctx)
	if err != nil || ownerNil(handle) || !valid() {
		return ReleaseManifest{}, ReleaseDelivery{}, time.Time{}, errInvalidRelease
	}
	r := releaseInputReader{ReadCloser: handle, valid: valid}
	handle = nil
	d, err = ReadDelivery(ctx, r)
	if err != nil || !valid() {
		return ReleaseManifest{}, ReleaseDelivery{}, time.Time{}, errInvalidRelease
	}
	manifest, err = VerifyRelease(s.Pins, d.Body, d.Signature, last)
	if err != nil {
		return ReleaseManifest{}, ReleaseDelivery{}, time.Time{}, errInvalidRelease
	}
	inputs, catalog := sha256.Sum256(d.Inputs), sha256.Sum256(d.Catalog)
	if hex.EncodeToString(inputs[:]) != manifest.InputsSHA256 ||
		hex.EncodeToString(catalog[:]) != manifest.CatalogSHA256 || !live() {
		return ReleaseManifest{}, ReleaseDelivery{}, time.Time{}, errInvalidRelease
	}
	return manifest, d, last, nil
}
