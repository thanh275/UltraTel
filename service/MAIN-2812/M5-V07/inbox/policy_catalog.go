package inbox

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"slices"
	"time"

	c "ultratel.local/chat/internal/chatcore"
	r "ultratel.local/chat/m5runtime"
)

// Supervisor cấp riêng một grant bất biến, độc lập với body và chữ ký.
// Nguồn phải xác nhận toàn bộ ghim, quyền pool, hạn và ràng buộc chứng thư.
// Giữ cấu hình bất biến suốt lifetime; hủy đồng thời khi quyền hoặc cấu hình
// thay đổi, kể cả khi không có request.
type policyCatalogGrant struct {
	environment string
	edition     uint64
	key         []byte
	ownerHost   string
	releaseHosts []string
	readOnly    *sql.DB
	address     string
	ownerOrigin string
	policyOrigin string
	deadline    time.Time
}

func (g policyCatalogGrant) snapshot() policyCatalogGrant {
	g.key = slices.Clone(g.key)
	g.releaseHosts = slices.Clone(g.releaseHosts)
	return g
}

// Quan sát trực tiếp tín hiệu hủy, không đợi callback chạy nền.
type policyCatalogScope struct {
	parent context.Context
}

func (s policyCatalogScope) Deadline() (time.Time, bool) { return s.parent.Deadline() }
func (s policyCatalogScope) Done() <-chan struct{}       { return s.parent.Done() }
func (s policyCatalogScope) Err() error                  { return s.parent.Err() }
func (policyCatalogScope) Value(any) any                 { return nil }

// check thuộc cùng thẩm quyền và lifetime đã cấp, không cấp quyền từ DTO.
// Mỗi lần kiểm nhận bản sao riêng; không chuyển check vào dịch vụ.
func servePolicyCatalog(
	lifetime context.Context,
	host PolicyHost,
	pin r.CatalogPin,
	body, signature []byte,
	check func(policyCatalogGrant) bool,
) error {
	if lifetime == nil || lifetime.Done() == nil || lifetime.Err() != nil ||
		host.Catalog != nil || host.ReadOnly == nil || check == nil {
		return c.Unavailable
	}
	deadline, ok := lifetime.Deadline()
	if !ok || !time.Now().Before(deadline) {
		return c.Unavailable
	}

	// Bên cấp giữ các đầu vào ổn định trong khi lấy bản sao, trước mọi callback.
	if len(body) == 0 || len(body) > 1<<20 || len(signature) != ed25519.SignatureSize {
		return c.Unavailable
	}
	document, detached := slices.Clone(body), slices.Clone(signature)
	grant := policyCatalogGrant{
		environment:  pin.Environment,
		edition:      pin.Edition,
		key:          slices.Clone(pin.Key),
		ownerHost:    pin.OwnerHost,
		releaseHosts: slices.Clone(pin.ReleaseHosts),
		readOnly:     host.ReadOnly,
		address:      host.Address,
		ownerOrigin:  host.OwnerOrigin,
		policyOrigin: host.PolicyOrigin,
		deadline:     deadline,
	}

	// Không kế thừa values hoặc cause của supervisor.
	ctx := policyCatalogScope{lifetime}

	valid := func() bool {
		return ctx.Err() == nil &&
			time.Now().Before(grant.deadline)
	}
	if !valid() || !check(grant.snapshot()) || !valid() {
		return c.Unavailable
	}

	catalog, err := r.LoadCatalog(r.CatalogPin{
		Key:          slices.Clone(grant.key),
		Edition:      grant.edition,
		Environment:  grant.environment,
		OwnerHost:    grant.ownerHost,
		ReleaseHosts: slices.Clone(grant.releaseHosts),
	}, document, detached)
	if err != nil || catalog == nil {
		return c.Unavailable
	}

	host.Catalog = catalog
	if !valid() || !check(grant.snapshot()) || !valid() {
		return c.Unavailable
	}
	if host.Serve(ctx) != nil {
		return c.Unavailable
	}
	return nil
}
