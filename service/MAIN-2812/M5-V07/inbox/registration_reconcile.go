package inbox

import (
	"context"
	"database/sql"
	"time"

	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/control"
	"ultratel.local/chat/internal/identity"
	"ultratel.local/chat/internal/restart"
	r "ultratel.local/chat/m5runtime"
)

// N: registration_reconcile.go
// Snapshot bất biến do nguồn grant độc lập cấp, không dựng từ DTO.
// binding định danh toàn bộ đầu vào A1 đã xác thực, không chỉ operation.
// Mọi thay đổi quyền, liên kết, pool hoặc catalog phải tăng revision.
type registrationGrant struct {
	key                         ClaimKey
	principal, role, binding    string
	revision                    uint64
	primary, owner, policy      *sql.DB
	catalog                     *r.CatalogTrust
}

func (g registrationGrant) valid() bool {
	if g.role != "registration" || g.revision == 0 ||
		g.principal == "" || g.binding == "" ||
		!token.MatchString(g.key.Environment) ||
		!token.MatchString(g.key.Flow) ||
		!token.MatchString(g.key.Operation) ||
		g.primary == nil || g.owner == nil || g.policy == nil ||
		g.primary == g.owner || g.primary == g.policy || g.owner == g.policy ||
		g.catalog == nil {
		return false
	}
	// RegistrationService kiểm thời hạn và gọi ForRegistration trên catalog gốc.
	s, err := r.RegistrationService(g.primary, g.catalog)
	return err == nil && s.DB == g.primary &&
		s.Environment == g.key.Environment && s.Trust != nil
}

// Chỉ nguồn A1 được bảo vệ mới cung cấp các hàm này.
// read(nil tx) đọc quyền hiện hành; với tx phải kiểm ngay trong tx đó.
// fence phải bảo đảm cùng grant còn hiệu lực tại commit thực sự;
// kiểm trước commit đơn thuần không đáp ứng hợp đồng này.
// claim khóa subject, flow, receipt theo thứ tự và kiểm toàn bộ binding.
// pair kiểm cả hai vai PIN đã xác nhận, không trả PIN.
// receipt đối chiếu toàn bộ khóa và đầu vào gốc với binding đã xác thực.
// Các hàm không commit, không giữ lại tx, không gọi chéo hay giao vé.
type registrationSource struct {
	read    func(context.Context, *sql.Tx, ClaimKey) (registrationGrant, error)
	fence   func(context.Context, *sql.Tx, registrationGrant) error
	claim   func(context.Context, *sql.Tx, registrationGrant) (control.Snapshot, control.Enroll, bool, error)
	pair    func(context.Context, *sql.Tx, registrationGrant, identity.Request, identity.Registration, string) error
	stage   func(context.Context, *sql.Tx, registrationGrant, control.RegistrationPlan) (string, time.Time, error)
	receipt func(context.Context, *sql.Tx, registrationGrant) (identity.Step, error)
	direct  registrationDirectStore
}

// Nguồn tin cậy khóa toàn bộ phòng trực tiếp của tài khoản cũ và trả
// số lượng độc lập, trạng thái đầy đủ và mốc cắt trong cùng giao dịch.
// Chỉ ghi trong tx đã cấp, không commit hoặc gọi dịch vụ ngoài.
type registrationDirectStore interface {
	lockDirect(context.Context, *sql.Tx, registrationGrant, c.Key) (rooms []restart.Prior, count int, complete bool, cut uint64, err error)
	stageFrozen(context.Context, *sql.Tx, registrationGrant, c.Key, uint64, []restart.Route) error
}

func (s registrationSource) authorize(ctx context.Context, key ClaimKey) (registrationGrant, error) {
	if ctx == nil || ctx.Err() != nil ||
		!token.MatchString(key.Environment) ||
		!token.MatchString(key.Flow) ||
		!token.MatchString(key.Operation) {
		return registrationGrant{}, c.Denied
	}
	if s.read == nil || s.receipt == nil {
		return registrationGrant{}, c.Unavailable
	}
	g, err := s.read(ctx, nil, key)
	if err != nil || ctx.Err() != nil || g.key != key || !g.valid() {
		return registrationGrant{}, c.Denied
	}
	return g, nil
}

func (s registrationSource) live(ctx context.Context, tx *sql.Tx, g registrationGrant) bool {
	if ctx == nil || ctx.Err() != nil || s.read == nil {
		return false
	}
	current, err := s.read(ctx, tx, g.key)
	return err == nil && current == g && current.valid() && ctx.Err() == nil
}

// Một adapter riêng cho đúng một lần CommitBoundRegistration.
// Chỉ F0 giữ adapter; nguồn ngoài chỉ nhận giá trị grant và tx.
type registrationAttempt struct {
	source registrationSource
	grant  registrationGrant
	tx     *sql.Tx
	used   bool
	paired bool
	staged bool
	replay bool
	closed bool
}

var _ RegistrationStore = (*registrationAttempt)(nil)

func (a *registrationAttempt) matches(ctx context.Context, tx *sql.Tx, key ClaimKey) bool {
	return !a.closed && tx != nil && tx == a.tx && key == a.grant.key &&
		a.source.live(ctx, tx, a.grant)
}

func (a *registrationAttempt) Claim(ctx context.Context, tx *sql.Tx, env, flow, op string) (control.Snapshot, control.Enroll, bool, error) {
	var snap control.Snapshot
	var in control.Enroll
	if a.used || tx == nil || a.grant.key != (ClaimKey{env, flow, op}) {
		return snap, in, false, c.Denied
	}
	a.used = true
	a.tx = tx
	if !a.matches(ctx, tx, a.grant.key) ||
		a.source.fence(ctx, tx, a.grant) != nil ||
		!a.matches(ctx, tx, a.grant.key) {
		return snap, in, false, c.Denied
	}
	s, input, replay, err := a.source.claim(ctx, tx, a.grant)
	if err != nil || !a.matches(ctx, tx, a.grant.key) {
		return snap, in, false, c.Denied
	}
	a.replay = replay
	return s, input, replay, nil
}

func (a *registrationAttempt) checkPair(ctx context.Context, tx *sql.Tx, key ClaimKey, q identity.Request, p identity.Registration, mail string) error {
	if a.replay || a.paired || a.staged || !a.matches(ctx, tx, key) {
		return c.Denied
	}
	a.paired = true
	if a.source.pair(ctx, tx, a.grant, q, p, mail) != nil ||
		!a.matches(ctx, tx, key) {
		return c.Denied
	}
	return nil
}

func (a *registrationAttempt) freezeDirect(ctx context.Context, tx *sql.Tx, p control.RegistrationPlan) error {
	old := c.Key{ID: p.Expected.ID, Generation: p.Expected.Generation}
	next := c.Key{ID: p.Intent.New.ID, Generation: p.Intent.New.Generation}
	if !old.Valid() || !next.Valid() || old.ID == next.ID {
		return c.Denied
	}
	store := a.source.direct
	if store == nil {
		return c.Unavailable
	}
	rooms, count, complete, cut, err := store.lockDirect(ctx, tx, a.grant, old)
	if err != nil || !complete || count != len(rooms) || cut == 0 {
		return c.Unavailable
	}
	seen := make(map[string]bool, len(rooms))
	routes := make([]restart.Route, 0, len(rooms))
	for _, prior := range rooms {
		room := prior.Room
		_, hasOld := room.Members[old]
		_, hasPeer := room.Members[prior.Peer]
		if !token.MatchString(room.ID) || seen[room.ID] || room.Version == 0 ||
			room.Kind != c.Direct || len(room.Members) != 2 || !hasOld || !hasPeer ||
			!prior.Peer.Valid() || prior.Peer.ID == old.ID || prior.Peer.ID == next.ID {
			return c.Denied
		}
		seen[room.ID] = true
		route, err := restart.Rebind(prior, old, c.Key{}, cut, false)
		if _, inherited := route.Room.Members[next]; err != nil || !route.Frozen || route.Next != (c.Key{}) || inherited {
			return c.Denied
		}
		routes = append(routes, route)
	}
	if !a.matches(ctx, tx, a.grant.key) || store.stageFrozen(ctx, tx, a.grant, old, cut, routes) != nil {
		return c.Unavailable
	}
	return nil
}

func (a *registrationAttempt) StageRegistration(ctx context.Context, tx *sql.Tx, env, flow, op string, p control.RegistrationPlan) (string, time.Time, error) {
	key := ClaimKey{env, flow, op}
	if a.replay || !a.paired || a.staged || !a.matches(ctx, tx, key) {
		return "", time.Time{}, c.Denied
	}
	a.staged = true
	// F0 đã kiểm validPlan; pending chỉ được lưu flow và receipt.
	if !p.Pending {
		replacing := p.Expected.ID != ""
		if p.Flow.Step() != identity.Done || p.Intent.RevokeOld != replacing || p.Intent.Supersedes != p.Expected.ID {
			return "", time.Time{}, c.Denied
		}
		if replacing {
			if err := a.freezeDirect(ctx, tx, p); err != nil {
				return "", time.Time{}, err
			}
			if !a.matches(ctx, tx, key) {
				return "", time.Time{}, c.Denied
			}
		}
	}
	room, until, err := a.source.stage(ctx, tx, a.grant, p)
	if err != nil || !a.matches(ctx, tx, key) {
		return "", time.Time{}, c.Unavailable
	}
	return room, until, nil
}

func (a *registrationAttempt) checkReceipt(ctx context.Context, tx *sql.Tx, key ClaimKey) (identity.Step, error) {
	if (!a.replay && !a.staged) || !a.matches(ctx, tx, key) {
		return "", c.Denied
	}
	a.closed = true
	return a.source.boundReceipt(ctx, tx, a.grant)
}

func (s registrationSource) boundReceipt(ctx context.Context, tx *sql.Tx, g registrationGrant) (identity.Step, error) {
	if tx == nil || !s.live(ctx, tx, g) {
		return "", c.Denied
	}
	step, err := s.receipt(ctx, tx, g)
	if err != nil || (step != identity.Pending && step != identity.Done) {
		return "", c.Stale
	}
	if !s.live(ctx, tx, g) {
		return "", c.Denied
	}
	return step, nil
}

// Caller cục bộ: thử ghi đúng một lần, không tự phát lại.
func (s registrationSource) commitRegistration(ctx context.Context, key ClaimKey) (identity.Step, error) {
	g, err := s.authorize(ctx, key)
	if err != nil {
		return "", err
	}
	if s.fence == nil || s.claim == nil || s.pair == nil || s.stage == nil {
		return "", c.Unavailable
	}
	a := &registrationAttempt{source: s, grant: g}
	err = CommitBoundRegistration(ctx, g.primary, g.catalog, g.key, a, a.checkPair, a.checkReceipt)
	a.closed = true
	a.tx = nil
	if err != nil && err != c.Unavailable {
		return "", err
	}
	// Cả nil và commit không rõ đều không phải bằng chứng hoàn tất.
	return s.reconcileGranted(ctx, g)
}

// Đường riêng khi mất kết quả: không gọi lại admission hoặc staging.
func (s registrationSource) reconcileRegistration(ctx context.Context, key ClaimKey) (identity.Step, error) {
	g, err := s.authorize(ctx, key)
	if err != nil {
		return "", err
	}
	return s.reconcileGranted(ctx, g)
}

func (s registrationSource) reconcileGranted(ctx context.Context, g registrationGrant) (identity.Step, error) {
	if !s.live(ctx, nil, g) {
		return "", c.Denied
	}
	tx, err := g.primary.BeginTx(ctx, &sql.TxOptions{
		Isolation: sql.LevelSerializable,
		ReadOnly:  true,
	})
	if err != nil {
		return "", c.Unavailable
	}
	defer tx.Rollback()

	step, err := s.boundReceipt(ctx, tx, g)
	if err != nil {
		return "", err
	}
	if ctx.Err() != nil || tx.Commit() != nil {
		return "", c.Unavailable
	}
	if !s.live(ctx, nil, g) {
		return "", c.Denied
	}
	return step, nil
}
