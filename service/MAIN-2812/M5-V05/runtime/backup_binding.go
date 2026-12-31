package m5runtime

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"slices"
	"sync"
	"time"

	"ultratel.local/chat/internal/admin"
	"ultratel.local/chat/internal/backup"
)

// Private supervisor only. Use the same cancellable worker link for RunBackups.
// Bind after mutual authentication; cancel on disconnect, re-pair or revocation.
// Poll must cap before decode, check the current plan and durably coalesce by
// (environment, ID), keeping the immutable original across restarts.
// Signal or read only. No transfer, owner session, restore or ACK here.
func (l *BackupLane) BindBackup(link context.Context, env string,
	poll func(context.Context, admin.Event, admin.Schedule) (*MacProof, error),
) (BackupPeer, error) {
	if l == nil || l.db == nil || link == nil || link.Done() == nil || link.Err() != nil ||
		poll == nil || env != l.pins.Environment || !l.catalog.WorkerValid(env) {
		return nil, unavailable
	}
	return &backupBinding{link: link, env: env, catalog: l.catalog,
		mac: bytes.Clone(l.pins.Mac), poll: poll, seen: make(map[string]struct{})}, nil
}

type backupBinding struct {
	link    context.Context
	env     string
	catalog *CatalogTrust
	mac     ed25519.PublicKey
	poll    func(context.Context, admin.Event, admin.Schedule) (*MacProof, error)
	mu      sync.Mutex
	event   admin.Event
	plan    admin.Schedule
	proof   *MacProof
	seen    map[string]struct{} // Job IDs only; local to this authenticated link.
}

// Cycle supplies Pending for both manual and scheduled jobs; never infer Manual.
func (b *backupBinding) selectBackup(e admin.Event, s admin.Schedule) bool {
	now := time.Now()
	if e.Environment != b.env || routeReceipt(e) != "backup" || e.Created.After(now) ||
		e.Created.Nanosecond()%1000 != 0 || s.Previous.Location() != time.UTC ||
		s.Previous.After(now) || s.Previous.Nanosecond()%1000 != 0 ||
		s.EveryHours < 1 || s.EveryHours > 8760 || s.KeepDays < 1 || s.KeepDays > 36500 {
		return false
	}
	if b.event.ID == e.ID {
		return sameEvent(b.event, e) && b.plan == s
	}
	if b.event.ID != "" && (!s.Previous.After(b.plan.Previous) ||
		(b.proof != nil && s.Previous.Before(b.proof.Final.At))) {
		return false
	}
	if _, old := b.seen[e.ID]; old {
		return false
	}
	b.seen[e.ID] = struct{}{}
	b.event, b.plan, b.proof = e, s, nil
	return true
}

// Cache only a matching original. This does not settle or mark a job verified.
func (b *backupBinding) remember(p MacProof, live func() bool) bool {
	f, c := p.Final, p.Completion
	if !sameEvent(f.Event, b.event) || c.Schedule != b.plan || f.Outcome != "verified" ||
		f.Domain != "UltraTel/D1/final/v1" || f.At.After(time.Now()) ||
		f.At.Nanosecond()%1000 != 0 || len(p.Signature) != ed25519.SignatureSize {
		return false
	}
	p.Signature = bytes.Clone(p.Signature)
	if !verifyRecord(b.mac, f, p.Signature) {
		return false
	}
	m, err := backup.Seal(c.Pin)
	r := c.Receipt
	if err != nil || m.Environment != b.env || m.At.Before(b.event.Created) ||
		!m.At.After(b.plan.Previous) || m.At.Nanosecond()%1000 != 0 ||
		r.Environment != b.env || r.Snapshot != m.ID || !r.At.Equal(f.At) ||
		r.At.Before(m.At) || r.Watermark != m.Ledger || r.Items != len(m.Items) || r.Bytes != m.Bytes {
		return false
	}
	p.Completion.Pin.Manifest = m
	d, err := payloadDigest(p.Completion)
	if err != nil || d != f.PayloadSHA256 || !live() {
		return false
	}
	b.proof = &p
	return true
}

func (b *backupBinding) Poll(ctx context.Context, e admin.Event, s admin.Schedule) (*MacProof, error) {
	if b == nil || ctx == nil || !b.mu.TryLock() {
		return nil, unavailable
	}
	defer b.mu.Unlock()
	end, ok := ctx.Deadline()
	if !ok {
		return nil, unavailable
	}
	one, cancel := context.WithDeadline(b.link, end)
	defer cancel()
	stop := context.AfterFunc(ctx, cancel)
	defer stop()
	live := func() bool {
		return ctx.Err() == nil && one.Err() == nil && b.link.Err() == nil &&
			time.Now().Before(end) && b.catalog.WorkerValid(b.env)
	}
	if !live() || !b.selectBackup(e, s) {
		return nil, unavailable
	}
	if b.proof == nil {
		p, err := b.poll(one, e, s)
		if err != nil || !live() {
			return nil, unavailable
		}
		if p == nil {
			return nil, nil
		}
		if !b.remember(*p, live) {
			return nil, unavailable
		}
	}
	out := *b.proof
	out.Signature = bytes.Clone(out.Signature)
	out.Completion.Pin.Manifest.Items = slices.Clone(out.Completion.Pin.Manifest.Items)
	if !live() {
		return nil, unavailable
	}
	return &out, nil
}
