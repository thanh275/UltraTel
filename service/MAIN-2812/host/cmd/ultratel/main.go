package main

import (
	"context"
	"crypto/ed25519"
	"io"
	"os"
	"reflect"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	host "ultratel.local/chat/host"
)

var registration struct {
	sync.Mutex
	attempted bool
	started   bool
	source    host.Provision
	staging   func(context.Context) (stagingChat, error)
	reserved  <-chan struct{}
}

// A separately reviewed platform-specific init must call install once without
// I/O so an independent supervisor supplies trusted pins and release authority.
// External credentials must never be serialized into code.
// A nil or duplicate registration permanently invalidates provisioning.
func install(source *host.SignedSource) {
	registration.Lock()
	defer registration.Unlock()
	installLocked(source)
}

func installLocked(source *host.SignedSource) {
	if registration.started {
		return
	}
	if registration.attempted {
		registration.source = nil
		registration.staging = nil
		return
	}
	registration.attempted = true
	registration.source = signedSource(source)
}

func signedSource(source *host.SignedSource) host.Provision {
	if source == nil || source.Open == nil || source.Now == nil ||
		source.Current == nil || source.Revoked == nil || source.Acquire == nil ||
		len(source.Pins.Key) != ed25519.PublicKeySize {
		return nil
	}
	return host.SignedProvision(*source)
}

// Missing, invalid or consumed provisioning exits with 78 before I/O.
// Launch failures exit with 1 without retrying.
func run() int {
	registration.Lock()
	if registration.started {
		registration.Unlock()
		return 78
	}
	acquire := registration.staging
	if acquire != nil {
		registration.started = true
		registration.staging = nil
	}
	registration.Unlock()
	if acquire != nil {
		return runStaging(acquire)
	}
	return runRegistered(nil, false)
}

func consume(source *host.SignedSource, paired bool) host.Provision {
	registration.Lock()
	defer registration.Unlock()
	if registration.started {
		if paired && source != nil && registration.reserved != nil && source.Revoked == registration.reserved {
			registration.reserved = nil
			return signedSource(source)
		}
		return nil
	}
	if paired {
		installLocked(source)
	}
	registration.started = true
	registration.staging = nil
	provision := registration.source
	registration.source = nil
	return provision
}

func runRegistered(pairedSource *host.SignedSource, paired bool) (code int) {
	defer func() {
		if recover() != nil {
			code = 1
		}
	}()
	source := consume(pairedSource, paired)

	if source == nil {
		return 78
	}
	if err := host.Launch(context.Background(), source); err != nil {
		return 1
	}
	return 0
}

type pairedStream struct {
	io.ReadCloser
	once sync.Once
	err  error
}

func (s *pairedStream) Close() error {
	s.once.Do(func() {
		s.err = io.ErrClosedPipe
		defer func() { _ = recover() }()
		s.err = s.ReadCloser.Close()
	})
	return s.err
}

func nilStream(stream io.ReadCloser) bool {
	v := reflect.ValueOf(stream)
	switch v.Kind() {
	case reflect.Invalid:
		return true
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return v.IsNil()
	}
	return false
}

// runPairedChat owns both resources from entry. The trusted supervisor must
// supply bounded, nonreentrant callbacks and a finite, cancel-safe ReadDelivery stream.
func runPairedChat(profile host.ChatProfile, stream io.ReadCloser, now func() time.Time, current func(host.ReleaseManifest) bool) (code int) {
	defer func() {
		if recover() != nil {
			code = 1
		}
	}()
	closeProfile := profile.Close
	var profileOnce sync.Once
	var profileClosed bool
	if closeProfile != nil {
		profile.Close = func() {
			profileOnce.Do(func() {
				closeProfile()
				profileClosed = true
			})
		}
		defer func() {
			profile.Close()
			if !profileClosed {
				code = 1
			}
		}()
	}
	if nilStream(stream) {
		return runRegistered(nil, true)
	}
	reader := &pairedStream{ReadCloser: stream}
	defer func() {
		if reader.Close() != nil {
			code = 1
		}
	}()
	if profile.Pins.Environment != "staging" || profile.Pins.Role != "chat" ||
		len(profile.Pins.Key) != ed25519.PublicKeySize || profile.Close == nil ||
		profile.Current == nil || profile.Revoked == nil || profile.Prepare == nil ||
		profile.Provide == nil || now == nil || current == nil {
		return runRegistered(nil, true)
	}
	profile.Pins.Key = slices.Clone(profile.Pins.Key)
	var opened atomic.Bool
	return runRegistered(&host.SignedSource{
		Pins: profile.Pins,
		Open: func(ctx context.Context) (io.ReadCloser, error) {
			if ctx == nil || ctx.Err() != nil || !opened.CompareAndSwap(false, true) {
				return nil, io.ErrClosedPipe
			}
			return reader, nil
		},
		Now:     now,
		Current: current,
		Revoked: profile.Revoked,
		Acquire: host.ChatAcquirer(profile),
	}, true)
}

func main() { os.Exit(run()) }
