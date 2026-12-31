package m5runtime

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io/fs"

	"ultratel.local/chat/internal/admin"
)

// OwnerHost runs one paired supervisor lifetime with frozen inputs.
// Watch must notify immediately on revocation so the supervisor stops.
// Watch and Read must honor cancellation. Detach must be idempotent.
type OwnerHost struct {
	Expected  OwnerGrant
	Read      func(context.Context) (OwnerGrant, error)
	Observe   ObserveMac
	Consume   ConsumeMFA
	Directory PhoneDirectory
	Fences    admin.Fences
	Addr      string
	TLS       tls.Certificate
	MacCA     *x509.CertPool
	Assets    fs.FS
	Watch     func(context.Context, Principal, uint64, func()) (func(), error)
}

// Run stops on grant revocation or loss of the private supervisor link.
func (h OwnerHost) Run(link context.Context) (result error) {
	if nilChatPort(link) || link.Done() == nil {
		return unavailable
	}
	defer func() {
		if err := link.Err(); err != nil {
			result = err
		}
	}()

	expected := h.Expected.internal()
	if link.Err() != nil || h.Read == nil || h.Watch == nil ||
		h.Observe == nil || h.Consume == nil || nilChatPort(h.Directory) ||
		nilChatPort(h.Fences) || h.Addr == "" || len(h.TLS.Certificate) == 0 ||
		nilChatPort(h.TLS.PrivateKey) || h.MacCA == nil || nilChatPort(h.Assets) ||
		!expected.valid() {
		return unavailable
	}

	child, cancel := context.WithCancel(ownerLifetimeScope{link})
	detach, err := h.Watch(child, expected.principal, expected.revision, cancel)
	if detach != nil {
		defer detach()
	}
	defer cancel()
	if err != nil || detach == nil || child.Err() != nil || link.Err() != nil {
		return unavailable
	}

	live, err := h.Read(child)
	current := live.internal()
	if err != nil || current != expected || !current.valid() ||
		child.Err() != nil || link.Err() != nil {
		return unavailable
	}

	_ = RunOwnerSupervisor(
		child, h.Expected, h.Read, h.Observe, h.Consume, h.Directory,
		h.Fences, h.Addr, h.TLS, h.MacCA, h.Assets,
	)
	return unavailable
}
