package host

import (
	"context"
	"database/sql"
	"reflect"
	"slices"
	"time"

	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
	"ultratel.local/chat/internal/m3flow"
	"ultratel.local/chat/internal/media"
)

// TransferIssuer is an in-process supervisor capability. Never serialize
// it or expose these methods as HTTP routes. Each call requires the
// issuer's own fresh A3 verification and revocation-bound context.
type TransferIssuer struct {
	binding           *transferBinding
	unplanned, pinned FileProvision
}

func (*TransferIssuer) MarshalJSON() ([]byte, error) { return nil, errChatUnavailable }

func snapshotLayout(l R2Layout) (m3flow.ObjectManifest, error) {
	if l.Fenced || len(l.Digests) == 0 || len(l.Digests) > 10000 {
		return m3flow.ObjectManifest{}, errR2Part
	}
	m := m3flow.ObjectManifest{Bucket: l.Binding.Bucket, Object: l.Object, Upload: l.Upload, Version: l.Version, Namespace: l.Namespace,
		Cipher: l.Cipher, Chunk: l.Chunk, Digests: make([]byte, 0, len(l.Digests)*32)}
	for i := range l.Digests {
		_, _, _, digest, err := l.part(i + 1)
		if err != nil {
			return m3flow.ObjectManifest{}, err
		}
		m.Digests = append(m.Digests, digest[:]...)
	}
	return m, nil
}

// Read the durable plan without holding a SQL lock over the R2 lease.
// Reject any change of namespace, immutable version or part digests.
// Preserve the issuer's own Current, handoff and one-use constraints.
func (b *transferBinding) pinManifest(files FileProvision) R2Acquire {
	return func(ctx context.Context, req R2Request) (R2Lease, error) {
		if !b.live(ctx) || req.Binding != files.Config.Binding {
			return R2Lease{}, errR2Part
		}
		plan, err := b.store.Manifest(ctx, req.Object)
		if err != nil || !b.live(ctx) {
			return R2Lease{}, errR2Part
		}
		lease, err := files.Acquire(ctx, req)
		accepted := false
		defer func() {
			if !accepted && lease.Release != nil {
				lease.Release()
			}
		}()
		if err != nil || lease.Release == nil || lease.Current == nil || lease.Layout.Binding != req.Binding ||
			len(lease.Layout.Digests) > 10000 || !b.live(ctx) || !lease.Current() {
			return R2Lease{}, errR2Part
		}
		lease.Layout.Digests = slices.Clone(lease.Layout.Digests)
		actual, err := snapshotLayout(lease.Layout)
		if err != nil || !reflect.DeepEqual(actual, plan) || !b.live(ctx) {
			return R2Lease{}, errR2Part
		}
		current := lease.Current
		lease.Current = func() bool { return b.live(ctx) && current() && b.live(ctx) }
		if !lease.Current() {
			return R2Lease{}, errR2Part
		}
		accepted = true
		return lease, nil
	}
}

func (i *TransferIssuer) active(ctx context.Context) bool {
	return i != nil && i.binding != nil && i.binding.live(ctx)
}
func (i *TransferIssuer) files(ctx context.Context, p FileProvision) (*FileService, error) {
	return p.open(ctx, p.Config.Binding.Environment, func() bool { return i.active(ctx) }, false)
}

// StageUpload binds the protected layout allocated by the existing R2
// broker. The lease is released before opening the plan-write transaction.
func (i *TransferIssuer) StageUpload(ctx context.Context, t devices.Ticket, key string, r m3flow.TransferRequest, upload string) error {
	if !i.active(ctx) || upload == "" {
		return c.Denied
	}
	if err := i.binding.store.CheckUploadTarget(ctx, t, key, r); err != nil {
		return err
	}
	call, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	service, err := i.files(call, i.unplanned)
	if err != nil {
		return c.Unavailable
	}
	lease, err := service.adapter.lock(call, R2Request{Binding: i.unplanned.Config.Binding, Action: "VERIFY", Object: r.Object, Upload: upload})
	if err != nil {
		return c.Denied
	}
	plan, err := func() (m3flow.ObjectManifest, error) {
		defer lease.Release()
		plan, err := snapshotLayout(lease.Layout)
		if err != nil || !lease.Current() || !i.active(call) {
			return m3flow.ObjectManifest{}, c.Denied
		}
		return plan, nil
	}()
	if err != nil || !i.active(call) {
		return c.Denied
	}
	return i.binding.store.StageUpload(ctx, t, key, r, plan)
}

// PrepareFinish independently verifies every private ciphertext part.
// The outer VerifiedFinish and GuardFinish perform their own fresh check.
func (i *TransferIssuer) PrepareFinish(ctx context.Context, t devices.Ticket, key, object string) (string, error) {
	if !i.active(ctx) || key == "" {
		return "", c.Denied
	}
	target, err := i.binding.store.InventoryTarget(ctx, t, object)
	if err != nil {
		return "", err
	}
	end := time.Now().Add(30 * time.Minute)
	if target.Expires.Before(end) {
		end = target.Expires
	}
	call, cancel := context.WithDeadline(ctx, end)
	defer cancel()
	service, err := i.files(call, i.pinned)
	if err != nil || !i.active(call) {
		return "", c.Unavailable
	}
	if err = service.Prepare(call, target.ID, target.Upload); err != nil {
		return "", c.Unavailable
	}
	b := i.pinned.Config.Binding
	evidence, err := service.adapter.Inventory(b.Environment, b.Bucket, b.Zone, target.ID, target.Upload)
	if err != nil || !i.active(call) {
		return "", c.Denied
	}
	return i.binding.store.StageInventory(call, t, key, target, evidence)
}

// UsePart invokes the approved private gateway only after the SQL permit
// is consumed. No plaintext, URL, object credential or permit is returned.
func (i *TransferIssuer) UsePart(ctx context.Context, t devices.Ticket, permit string) error {
	if !i.active(ctx) {
		return c.Denied
	}
	call, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	service, err := i.files(call, i.pinned)
	if err != nil || !i.active(call) {
		return c.Unavailable
	}
	return i.binding.store.UsePart(call, t, permit, service.gateway)
}

// StagePublication belongs to the independently authorized content
// issuer immediately after its dedicated attachment_message lease insert.
func (i *TransferIssuer) StagePublication(ctx context.Context, tx *sql.Tx, a c.Actor, key string, p m3flow.Publication, origin string) error {
	if !i.active(ctx) {
		return c.Denied
	}
	return i.binding.store.StagePublication(ctx, tx, a, key, p, origin)
}

func (i *TransferIssuer) StageLink(ctx context.Context, tx *sql.Tx, a c.Actor, room, id string, body c.Sealed) error {
	if !i.active(ctx) {
		return c.Denied
	}
	return i.binding.store.StageLink(ctx, tx, a, room, id, body)
}

func (i *TransferIssuer) TakePage(ctx context.Context, t devices.Ticket, room, category, handle string) ([]media.Entry, error) {
	if !i.active(ctx) {
		return nil, c.Denied
	}
	return i.binding.store.TakePage(ctx, t, room, category, handle)
}
