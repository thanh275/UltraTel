package main

import (
	"context"
	"crypto/x509"
	"reflect"
	"sync"
	"time"

	host "ultratel.local/chat/host"
)

// The authenticated supervisor transfers exclusive, immutable handles and
// delivery buffers, including on partial failure. It must honor the opening
// deadline, release unreturned resources and synchronously close lost on loss
// of authority. The template's Close releases all transferred handles.
type stagingChat struct {
	pins        host.ReleasePins
	release     host.ReleaseDelivery
	template    host.ChatProfile
	roles       [3]host.RoleCertificate
	serverRoots *x509.CertPool
	clientRoots *x509.CertPool
	clock       func() time.Time
	state       func(host.ReleaseManifest) bool
	lost        <-chan struct{}
}

// A compiled private supervisor registers only the deferred acquisition.
func installStaging(acquire func(context.Context) (stagingChat, error)) {
	registration.Lock()
	defer registration.Unlock()
	if registration.started {
		return
	}
	if registration.attempted {
		registration.source = nil
		registration.staging = nil
		return
	}
	registration.attempted = true
	registration.staging = acquire
}

func runStaging(acquire func(context.Context) (stagingChat, error)) (code int) {
	defer func() {
		if recover() != nil {
			code = 1
		}
	}()
	opening, stop := context.WithTimeout(context.Background(), 30*time.Second)
	defer stop()
	s, err := acquire(opening)
	defer s.release.Clear()
	t := s.template
	if t.Close != nil {
		t.Close = sync.OnceFunc(t.Close)
		defer t.Close()
	}
	deadline, _ := opening.Deadline()
	if err != nil || opening.Err() != nil || !time.Now().Before(deadline) {
		return 1
	}
	stop()
	if t.Close == nil || t.Prepare == nil || t.Provide == nil ||
		t.Current != nil || t.Revoked != nil || !reflect.ValueOf(t.Pins).IsZero() ||
		!reflect.ValueOf(t.Policy).IsZero() || !reflect.ValueOf(t.Chat).IsZero() ||
		!reflect.ValueOf(t.Rooms).IsZero() {
		return 78
	}

	lifetime, cancel := context.WithCancel(context.Background())
	defer cancel()
	lease, err := host.NewStageLease(lifetime, s.pins, s.release.Body, s.release.Signature, s.lost, s.clock, s.state)
	if err != nil {
		return 78
	}
	defer lease.Close()
	manifest, err := lease.Manifest()
	if err != nil {
		return 78
	}
	revoked := lease.Revoked()
	dbs, err := host.ChatDatabases(manifest, s.roles, s.serverRoots, s.clientRoots, lease.Current, revoked)
	if err != nil {
		return 78
	}
	profile := host.ChatProfile{
		Pins:    s.pins,
		Catalog: t.Catalog,
		Policy:  dbs[0],
		Chat:    dbs[1],
		Rooms:   dbs[2],
		Prepare: t.Prepare,
		Provide: t.Provide,
		Current: lease.Current,
		Revoked: revoked,
		Close:   t.Close,
	}
	stream, err := host.DeliveryChannel(lifetime, s.release, revoked)
	if err != nil {
		return 78
	}
	s.release.Clear()

	// Only this lease's private broadcast can redeem the consumed slot.
	registration.Lock()
	registration.reserved = revoked
	registration.Unlock()
	defer func() {
		registration.Lock()
		registration.reserved = nil
		registration.Unlock()
	}()
	return runPairedChat(profile, stream, lease.Now, lease.Matches)
}
