package host

import (
	"context"
	"encoding/binary"
	"io"
	"time"
)

// ReleaseDelivery contains untrusted bytes. SignedProvision must independently
// validate them using authority supplied by the trusted supervisor.
type ReleaseDelivery struct {
	Body, Signature, Inputs, Catalog []byte
}

// Clear erases the delivery buffers and releases their references.
func (d *ReleaseDelivery) Clear() {
	if d == nil {
		return
	}
	clear(d.Body)
	clear(d.Signature)
	clear(d.Inputs)
	clear(d.Catalog)
	*d = ReleaseDelivery{}
}

func closeDelivery(r io.ReadCloser) (ok bool) {
	defer func() {
		if recover() != nil {
			ok = false
		}
	}()
	return r.Close() == nil
}

// ReadDelivery takes ownership of a finite trusted supervisor pipe, including
// on failure. Close must be safe concurrently with Read, interrupt blocked
// reads and return promptly. The caller must Clear the result after use.
// Framing conveys no trust. Always validate independently with SignedProvision.
func ReadDelivery(ctx context.Context, r io.ReadCloser) (d ReleaseDelivery, err error) {
	if ownerNil(r) {
		return ReleaseDelivery{}, errInvalidRelease
	}
	var finish chan struct{}
	var joined chan bool
	var deadline time.Time
	defer func() {
		if recover() != nil || err != nil {
			d.Clear()
			err = errInvalidRelease
		}
	}()
	defer func() {
		if finish == nil {
			closeDelivery(r)
			err = errInvalidRelease
			return
		}
		close(finish)
		if !<-joined || ctx.Err() != nil || !time.Now().Before(deadline) {
			err = errInvalidRelease
		}
	}()
	if ownerNil(ctx) || ctx.Err() != nil {
		return d, errInvalidRelease
	}
	var ok bool
	deadline, ok = ctx.Deadline()
	remaining := time.Until(deadline)
	if !ok || remaining <= 0 || remaining > 30*time.Second {
		return d, errInvalidRelease
	}
	done := ctx.Done()
	if done == nil {
		return d, errInvalidRelease
	}
	timer := time.NewTimer(time.Until(deadline))
	defer timer.Stop()
	finish = make(chan struct{})
	joined = make(chan bool)
	go func() {
		completed := false
		select {
		case <-finish:
			completed = true
		case <-done:
		case <-timer.C:
		}
		joined <- closeDelivery(r) && completed
	}()
	var header [20]byte
	defer clear(header[:])
	var extra [1]byte
	defer clear(extra[:])
	read := func(p []byte, final bool) bool {
		for len(p) > 0 {
			if ctx.Err() != nil || !time.Now().Before(deadline) {
				return false
			}
			n, e := r.Read(p)
			if n <= 0 || n > len(p) {
				return false
			}
			p = p[n:]
			if e != nil {
				return final && len(p) == 0 && e == io.EOF
			}
		}
		if !final {
			return true
		}
		n, e := r.Read(extra[:])
		return n == 0 && e == io.EOF
	}
	if !read(header[:], false) || string(header[:8]) != "UTREL001" {
		return d, errInvalidRelease
	}
	body := binary.BigEndian.Uint32(header[8:12])
	inputs := binary.BigEndian.Uint32(header[12:16])
	catalog := binary.BigEndian.Uint32(header[16:20])
	if body == 0 || body > 16<<10 || inputs == 0 || inputs > 4<<20 || catalog == 0 || catalog > 4<<20 {
		return d, errInvalidRelease
	}
	d.Body = make([]byte, body)
	d.Signature = make([]byte, 64)
	d.Inputs = make([]byte, inputs)
	d.Catalog = make([]byte, catalog)
	if !read(d.Body, false) || !read(d.Signature, false) || !read(d.Inputs, false) || !read(d.Catalog, true) {
		return d, errInvalidRelease
	}
	return d, nil
}
