// N: server/internal/identity/mail_delivery.go
package identity

// Chỉ chủ bảo vệ cấp lượt, ghim riêng khóa và bên nhận đúng đích,
// đúng đời trước khi dùng. Mọi bản sao cùng tiêu thụ một lượt.
//
// Bên cấp phải kiểm lại quyền, đời và hạn ngay tại giao, bảo đảm chỉ
// nhận một lần theo toàn khóa kể cả đối soát giữa các lượt. Không phát
// lại Verify, giữ vật chứng, xếp hàng, chuyển hướng hay gọi lại guard.
// Bên nhận đồng bộ không giữ giao dịch. A3 kiểm lại dưới khóa riêng;
// giao thành công không phải cam kết A3.
type mailDeliveryTurn struct {
	key   mailTxKey
	ports mailTxPorts
	give  func(MailPIN) error
	used  chan struct{}
}

func newMailDeliveryTurn(k mailTxKey, p mailTxPorts, give func(MailPIN) error) (mailDeliveryTurn, error) {
	if !k.valid() || k.q.action != mailVerify {
		return mailDeliveryTurn{}, Denied
	}
	if p.guard == nil || p.reader == nil || give == nil {
		return mailDeliveryTurn{}, Unavailable
	}
	return mailDeliveryTurn{
		key:   k,
		ports: p,
		give:  give,
		used:  make(chan struct{}, 1),
	}, nil
}

// Chốt dùng chung không giữ khóa qua callback, kể cả khi gọi lồng.
func (d mailDeliveryTurn) claim() error {
	select {
	case d.used <- struct{}{}:
	default:
		return Denied
	}
	if !d.key.valid() || d.key.q.action != mailVerify {
		return Denied
	}
	if d.ports.guard == nil || d.ports.reader == nil || d.give == nil {
		return Unavailable
	}
	return nil
}

// F0.open không nhận quyền nhả khi hold trả lỗi.
type mailDeliveryGuard struct {
	guard mailTxGuard
}

func (g mailDeliveryGuard) hold(k mailTxKey) (func(), error) {
	release, err := g.guard.hold(k)
	if err != nil {
		if release != nil {
			release()
		}
		return nil, mailTxError(err)
	}
	if release == nil {
		return nil, Unavailable
	}
	return release, nil
}

// Yêu cầu mới: không tự đối soát khi kết quả Verify bất định.
func (d mailDeliveryTurn) fresh() error {
	if err := d.claim(); err != nil {
		return err
	}
	p, k := d.ports, d.key
	if p.writer == nil {
		return Unavailable
	}
	p.guard = mailDeliveryGuard{guard: p.guard}
	pin, err := p.verify(k)
	if err != nil {
		return mailTxError(err)
	}
	// F0.verify đã trả và nhả hàng rào của lượt xác minh.
	return d.deliver(&pin)
}

// Chỉ dành cho kết quả chưa rõ; không mở writer hoặc dùng lại OTP.
func (d mailDeliveryTurn) reconcile() error {
	if err := d.claim(); err != nil {
		return err
	}
	return d.deliver(nil)
}

// want chỉ tồn tại trên đường mới; cả hai đường đều đọc lại sổ bền.
func (d mailDeliveryTurn) deliver(want *MailPIN) error {
	k, p := d.key, d.ports
	release, err := p.guard.hold(k)
	if release != nil {
		defer release()
	}
	if err != nil {
		return mailTxError(err)
	}
	if release == nil {
		return Unavailable
	}

	r, found, err := p.reader.readCommitted(k)
	if err != nil {
		return mailTxError(err)
	}
	if !found {
		if r != (mailTxRead{}) {
			return Unavailable
		}
		return Stale
	}
	if !r.committed {
		return Unavailable
	}
	c := r.fact
	if c.key != k {
		return Stale
	}
	if c.denied {
		return Denied
	}
	if err := k.checkFact(c); err != nil {
		return mailTxError(err)
	}
	if err := k.live(r.current); err != nil {
		return mailTxError(err)
	}

	q := k.q
	s := r.current.snapshot()
	if !s.exists || s.flow != c.next || !q.matches(s.flow, s) {
		return Stale
	}
	if s.at.Before(c.pin.verifiedAt) {
		return Stale
	}
	if !s.at.Before(c.pin.until) {
		return Expired
	}
	pin := MailPIN{record: c.pin}
	if want != nil && pin != *want {
		return Stale
	}
	if !pin.Matches(s.at, s.flow, s.owner, s.platform, s.device,
		q.request.FlowID, q.challengeID, q.operation,
		k.installation, k.lifetime) {
		return Stale
	}

	// readCommitted đã kết thúc giao dịch; chỉ còn hàng rào giao.
	return mailTxError(d.give(pin))
}
