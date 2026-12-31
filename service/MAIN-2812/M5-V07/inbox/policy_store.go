package inbox

import (
	"context"
	"database/sql/driver"
	"io"
	"slices"
	"time"

	c "ultratel.local/chat/internal/chatcore"
	r "ultratel.local/chat/m5runtime"
)

// Nguồn tin cậy của supervisor, gắn với một môi trường và lifetime.
// acquire chỉ cấp connector đọc riêng; lỗi không chuyển quyền sở hữu.
// Thành công chuyển toàn bộ quyền sở hữu, không dùng chung.
// Nguồn kiểm quyền độc lập tại mỗi Connect và cưỡng chế lifetime.
// active kiểm quyền còn hiệu lực trước bàn giao; check xác nhận độc lập
// toàn bộ grant, đúng pool, cấu hình, chứng thư và hạn đã cấp.
type policyStoreSource struct {
	acquire func(context.Context, string) (driver.Connector, error)
	active  func(context.Context, string) bool
	check   func(policyCatalogGrant) bool
}

// Supervisor giữ bất biến cấu hình và mọi lát cắt suốt lượt,
// hủy lifetime khi thu hồi quyền và không giữ pool sau lượt.
func servePolicyStore(
	lifetime context.Context,
	host PolicyHost,
	pin r.CatalogPin,
	body, signature []byte,
	source policyStoreSource,
) (result error) {
	if lifetime == nil || lifetime.Done() == nil ||
		host.ReadOnly != nil || host.Catalog != nil ||
		host.Address == "" || host.OwnerOrigin == "" || host.PolicyOrigin == "" ||
		len(host.Certificate.Certificate) == 0 || host.Certificate.PrivateKey == nil ||
		source.acquire == nil || source.active == nil || source.check == nil {
		return c.Unavailable
	}

	ctx := policyCatalogScope{lifetime}
	deadline, ok := ctx.Deadline()
	if !ok {
		return c.Unavailable
	}
	valid := func() bool {
		return ctx.Err() == nil && time.Now().Before(deadline)
	}
	if !valid() {
		return c.Unavailable
	}

	// Dùng chính bộ xác minh hiện có, gồm tiền điều kiện label của F1.
	// Không thay thế hai chốt quyền và lần nạp catalog của F0.
	if catalog, err := r.LoadCatalog(pin, body, signature); err != nil || catalog == nil {
		return c.Unavailable
	}
	environment := pin.Environment
	authorized := func() bool {
		return valid() && source.active(ctx, environment) && valid()
	}
	if !authorized() {
		return c.Unavailable
	}

	connector, err := source.acquire(ctx, environment)
	if err != nil || connector == nil {
		return c.Unavailable
	}
	if !authorized() {
		if closer, ok := connector.(io.Closer); ok {
			if closer.Close() != nil {
				return c.Unavailable
			}
		}
		return c.Unavailable
	}

	// Connector khác nil và environment đã qua cùng label của runtime.
	// Từ đây F1 nhận sở hữu, kể cả khi CheckDB thất bại.
	db, err := r.OpenStore(ctx, connector, environment, false)
	if err != nil || db == nil {
		return c.Unavailable
	}
	defer func() {
		if db.Close() != nil {
			result = c.Unavailable
		}
	}()
	if !authorized() {
		return c.Unavailable
	}

	host.ReadOnly = db
	check := func(g policyCatalogGrant) bool {
		return valid() &&
			g.readOnly == db &&
			g.environment == environment &&
			g.edition == pin.Edition &&
			slices.Equal(g.key, pin.Key) &&
			g.ownerHost == pin.OwnerHost &&
			slices.Equal(g.releaseHosts, pin.ReleaseHosts) &&
			g.address == host.Address &&
			g.ownerOrigin == host.OwnerOrigin &&
			g.policyOrigin == host.PolicyOrigin &&
			g.deadline.Equal(deadline) &&
			source.check(g) && valid()
	}
	if servePolicyCatalog(ctx, host, pin, body, signature, check) != nil {
		return c.Unavailable
	}
	return nil
}
