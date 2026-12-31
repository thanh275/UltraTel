package host

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"sync"
	"time"
)

// StageLease binds a verified staging chat release to live supervisor authority.
type StageLease struct {
	lease *stageLeaseState
}

type stageLeaseState struct {
	parent   context.Context
	done     <-chan struct{}
	lost     <-chan struct{}
	clock    func() time.Time
	state    func(ReleaseManifest) bool
	manifest ReleaseManifest
	deadline time.Time
	revoked  chan struct{}
	joined   chan struct{}
	once     sync.Once
	mu       sync.Mutex
	last     time.Time
}

// NewStageLease requires independently authenticated pins and bounded,
// non-reentrant authoritative callbacks. The supervisor must synchronously
// close lost on any authority change. The caller must close the lease after use.
func NewStageLease(parent context.Context, pins ReleasePins, body, signature []byte, lost <-chan struct{}, clock func() time.Time, state func(ReleaseManifest) bool) (lease *StageLease, err error) {
	defer func() {
		if recover() != nil {
			lease, err = nil, errInvalidRelease
		}
	}()
	if !chatContextLive(parent) || lost == nil || clock == nil || state == nil ||
		pins.Environment != "staging" || pins.Role != "chat" || len(pins.Key) != ed25519.PublicKeySize ||
		len(body) == 0 || len(body) > 16<<10 || len(signature) != ed25519.SignatureSize {
		return nil, errInvalidRelease
	}
	pins.Key = bytes.Clone(pins.Key)
	defer clear(pins.Key)
	body = bytes.Clone(body)
	defer clear(body)
	signature = bytes.Clone(signature)
	defer clear(signature)

	s := &stageLeaseState{
		parent:  parent,
		done:    parent.Done(),
		lost:    lost,
		clock:   clock,
		state:   state,
		revoked: make(chan struct{}),
		joined:  make(chan struct{}),
	}
	if s.done == nil || !s.live() {
		return nil, errInvalidRelease
	}
	start := time.Now()
	s.last = clock()
	if s.last.IsZero() || s.last.Location() != time.UTC || !s.live() {
		return nil, errInvalidRelease
	}
	s.manifest, err = VerifyRelease(pins, body, signature, s.last)
	if err != nil {
		return nil, errInvalidRelease
	}
	until := time.Unix(s.manifest.Until, 0).UTC()
	s.deadline = start.Add(until.Sub(s.last))
	lease = &StageLease{lease: s}
	if !lease.Current() {
		return nil, errInvalidRelease
	}
	remaining := min(time.Until(s.deadline), until.Sub(s.last))
	if remaining <= 0 || !s.live() {
		s.revoke()
		return nil, errInvalidRelease
	}
	timer := time.NewTimer(remaining)
	go func() {
		defer close(s.joined)
		defer timer.Stop()
		defer s.revoke()
		select {
		case <-s.done:
		case <-s.lost:
		case <-s.revoked:
		case <-timer.C:
		}
	}()
	return lease, nil
}

func (s *stageLeaseState) revoke() {
	s.once.Do(func() { close(s.revoked) })
}

func (s *stageLeaseState) live() bool {
	if !chatContextLive(s.parent) || (!s.deadline.IsZero() && !time.Now().Before(s.deadline)) {
		return false
	}
	select {
	case <-s.done:
	case <-s.lost:
	case <-s.revoked:
	default:
		return true
	}
	return false
}

func (s *stageLeaseState) sample() bool {
	if !s.live() {
		return false
	}
	now := s.clock()
	if now.IsZero() || now.Location() != time.UTC || now.Before(s.last) ||
		now.Unix() < s.manifest.From || now.Unix() >= s.manifest.Until || !s.live() {
		return false
	}
	s.last = now
	return true
}

func (l *StageLease) read() (manifest ReleaseManifest, now time.Time, ok bool) {
	if l == nil || l.lease == nil {
		return ReleaseManifest{}, time.Time{}, false
	}
	s := l.lease
	select {
	case <-s.revoked:
		return ReleaseManifest{}, time.Time{}, false
	default:
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	defer func() {
		if recover() != nil || !ok {
			s.revoke()
			manifest, now, ok = ReleaseManifest{}, time.Time{}, false
		}
	}()
	if !s.sample() || !s.state(s.manifest) || !s.sample() {
		return ReleaseManifest{}, time.Time{}, false
	}
	return s.manifest, s.last, true
}

// Manifest returns the exact signed manifest while authority remains live.
func (l *StageLease) Manifest() (ReleaseManifest, error) {
	m, _, ok := l.read()
	if !ok {
		return ReleaseManifest{}, errInvalidRelease
	}
	return m, nil
}

// Current checks the signed time window and supervisor authority.
func (l *StageLease) Current() bool {
	_, _, ok := l.read()
	return ok
}

// Matches checks every manifest field against the live signed release.
func (l *StageLease) Matches(m ReleaseManifest) bool {
	verified, _, ok := l.read()
	return ok && verified == m
}

// Now returns trusted UTC time or the zero value after authority loss.
func (l *StageLease) Now() time.Time {
	_, now, _ := l.read()
	return now
}

// Revoked returns the broadcast channel for permanent authority loss.
func (l *StageLease) Revoked() <-chan struct{} {
	if l == nil || l.lease == nil {
		closed := make(chan struct{})
		close(closed)
		return closed
	}
	l.Current()
	return l.lease.revoked
}

// Close revokes the lease and joins its watcher without waiting for callbacks.
func (l *StageLease) Close() {
	if l == nil || l.lease == nil {
		return
	}
	l.lease.revoke()
	<-l.lease.joined
}
