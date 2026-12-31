package inbox

import (
	"context"
	"database/sql"
	"net/netip"
	"time"

	c "ultratel.local/chat/internal/chatcore"
	r "ultratel.local/chat/m5runtime"
)

// ReadinessHost serves internal DB readiness, not HTTPS liveness.
// The supervisor supplies a separate loopback address and a deadline bounded
// by the grant, cancels on revocation, and retains ownership of ReadOnly.
type ReadinessHost struct {
	ReadOnly                           *sql.DB
	OwnerOrigin, PolicyOrigin, Address string
	Catalog                            *r.CatalogTrust
}

func (h ReadinessHost) Serve(ctx context.Context) error {
	if ctx == nil || ctx.Err() != nil || h.ReadOnly == nil || h.Catalog == nil {
		return c.Unavailable
	}
	deadline, ok := ctx.Deadline()
	if !ok || !time.Now().Before(deadline) {
		return c.Unavailable
	}
	ap, err := netip.ParseAddrPort(h.Address)
	if err != nil || ap.String() != h.Address || ap.Port() == 0 || ap.Addr().Zone() != "" {
		return c.Unavailable
	}
	if host := ap.Addr().String(); host != "127.0.0.1" && host != "::1" {
		return c.Unavailable
	}
	channel, err := r.PolicyChannel(h.ReadOnly, h.OwnerOrigin, h.PolicyOrigin, h.Catalog)
	if err != nil || preflight(ctx, channel, false) != nil {
		return c.Unavailable
	}
	if ctx.Err() != nil || !time.Now().Before(deadline) {
		return c.Unavailable
	}
	if err := channel.ServeReadiness(ctx, h.Address); err != nil || ctx.Err() == nil {
		return c.Unavailable
	}
	return nil
}
