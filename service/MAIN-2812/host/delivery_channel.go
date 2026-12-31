package host

import (
	"context"
	"encoding/binary"
	"io"
	"sync"
	"time"
)

// DeliveryFrame copies an untrusted staging delivery into ReadDelivery framing.
// The caller must clear the returned frame after use.
func DeliveryFrame(d ReleaseDelivery) (frame []byte, err error) {
	defer func() {
		if recover() != nil || err != nil {
			clear(frame)
			frame, err = nil, errInvalidRelease
		}
	}()
	if len(d.Body) == 0 || len(d.Body) > 16<<10 || len(d.Signature) != 64 ||
		len(d.Inputs) == 0 || len(d.Inputs) > 4<<20 || len(d.Catalog) == 0 || len(d.Catalog) > 4<<20 {
		return nil, errInvalidRelease
	}
	frame = make([]byte, 20+len(d.Body)+len(d.Signature)+len(d.Inputs)+len(d.Catalog))
	copy(frame[:8], "UTREL001")
	binary.BigEndian.PutUint32(frame[8:12], uint32(len(d.Body)))
	binary.BigEndian.PutUint32(frame[12:16], uint32(len(d.Inputs)))
	binary.BigEndian.PutUint32(frame[16:20], uint32(len(d.Catalog)))
	offset := 20
	offset += copy(frame[offset:], d.Body)
	offset += copy(frame[offset:], d.Signature)
	offset += copy(frame[offset:], d.Inputs)
	copy(frame[offset:], d.Catalog)
	return frame, nil
}

type deliveryChannel struct {
	readMu  sync.Mutex
	mu      sync.Mutex
	ctx     context.Context
	done    <-chan struct{}
	revoked <-chan struct{}
	frame   []byte
	offset  int
	eof     bool
	closed  bool
}

// DeliveryChannel opens a finite staging stream. Framing conveys no trust.
// The caller must close the stream even if it stops reading early.
func DeliveryChannel(ctx context.Context, d ReleaseDelivery, revoked <-chan struct{}) (stream io.ReadCloser, err error) {
	r := &deliveryChannel{ctx: ctx, revoked: revoked}
	defer func() {
		if recover() != nil || err != nil {
			r.Close()
			stream, err = nil, errInvalidRelease
		}
	}()
	if ownerNil(ctx) || revoked == nil {
		return nil, errInvalidRelease
	}
	r.done = ctx.Done()
	if r.done == nil || !r.live() {
		return nil, errInvalidRelease
	}
	r.frame, err = DeliveryFrame(d)
	if err != nil || !r.live() {
		return nil, errInvalidRelease
	}
	return r, nil
}

func (r *deliveryChannel) live() bool {
	if r.ctx.Done() != r.done || r.ctx.Err() != nil {
		return false
	}
	if deadline, ok := r.ctx.Deadline(); ok && !time.Now().Before(deadline) {
		return false
	}
	select {
	case <-r.done:
		return false
	case <-r.revoked:
		return false
	default:
		return true
	}
}

// erase requires mu and releases the entire frame, including consumed bytes.
func (r *deliveryChannel) erase() {
	if r.frame != nil {
		clear(r.frame)
		r.frame = nil
	}
}

func (r *deliveryChannel) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.closed = true
	r.erase()
	return nil
}

func (r *deliveryChannel) Read(p []byte) (n int, err error) {
	r.readMu.Lock()
	defer r.readMu.Unlock()
	defer func() {
		if recover() != nil || (err != nil && err != io.EOF) {
			clear(p[:n])
			r.Close()
			n, err = 0, errInvalidRelease
		}
	}()
	if !r.live() {
		return 0, errInvalidRelease
	}
	// Keep context callbacks outside mu so Close never waits on them.
	func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		switch {
		case r.closed:
			err = errInvalidRelease
		case len(p) == 0:
			return
		case r.eof:
			err = io.EOF
		case r.offset < 0 || r.offset >= len(r.frame):
			err = errInvalidRelease
		default:
			n = copy(p, r.frame[r.offset:])
			r.offset += n
			if r.offset == len(r.frame) {
				r.erase()
				r.eof = true
			}
		}
	}()
	if !r.live() {
		err = errInvalidRelease
	}
	r.mu.Lock()
	if r.closed {
		err = errInvalidRelease
	}
	r.mu.Unlock()
	return n, err
}
