// N: server/internal/identity/mail_transaction.go
package identity

import "time"

// Chỉ adapter bảo vệ được dựng khóa này. Đời là định danh kết nối,
// không phải thời hạn OTP hay thời hạn của vật chứng PIN.
type mailTxKey struct {
	q                      mailRequest
	installation, lifetime string
}

func (k mailTxKey) valid() bool {
	q := k.q
	p := q.request.Platform
	return k.installation != "" && k.lifetime != "" &&
		(p == "IP" || p == "AN") && q.owner.valid() &&
		q.request.Purpose == Login && q.operation != "" &&
		q.request.FlowID != "" && q.request.Device != "" &&
		q.challengeID != "" && q.valid()
}

// Dữ liệu thuần từ sổ; không lưu snapshot có budget hoặc proof.
type mailTxFact struct {
	key      mailTxKey
	next     Flow
	dispatch Dispatch
	denied   bool
	pin      mailPINRecord
}

// Sổ đọc xác nhận committed từ trạng thái bền, không từ ý định ghi.
// current là ảnh mới dưới khóa giao kết quả, không phải ảnh lúc ghi.
type mailTxRead struct {
	fact      mailTxFact
	committed bool
	current   mailTxState
}

type mailTxState struct {
	at                     time.Time
	owner                  Owner
	device                 string
	platform               Platform
	installation, lifetime string
	eligible, exists       bool
	flow                   Flow
}

func (s mailTxState) snapshot() mailSnapshot {
	return mailSnapshot{
		at:       s.at,
		owner:    s.owner,
		device:   s.device,
		platform: s.platform,
		eligible: s.eligible,
		exists:   s.exists,
		flow:     s.flow,
	}
}

func (k mailTxKey) live(s mailTxState) error {
	q := k.q
	if s.at.IsZero() {
		return Unavailable
	}
	if s.installation != k.installation || s.lifetime != k.lifetime ||
		s.owner != q.owner || s.device != q.request.Device ||
		s.platform != q.request.Platform {
		return Stale
	}
	if !s.eligible {
		return Denied
	}
	if !s.at.Before(q.request.Until) {
		return Expired
	}
	return mailTxError(q.live(s.snapshot()))
}

// Chỉ tồn tại trong callback ghi. pinUntil do chính sách có thẩm quyền
// cấp cho lần Verify này; không suy ra từ Lifetime của OTP.
type mailTxLoad struct {
	state    mailTxState
	limits   Limits
	budget   Budget
	proof    OTPAuthority
	pinUntil time.Time
}

// Hợp đồng nguồn bền:
//   - Trước callback khóa operation toàn cục (kể cả khóa chưa tồn tại),
//     FlowID, chủ, binding thiết bị, đời và quyền hiện hành.
//   - lookup tìm theo operation, không lọc trước theo các phần khóa khác.
//     Chỉ (zero, false, nil) biểu thị chắc chắn chưa ghi.
//   - load đọc giờ chuẩn, trạng thái và phiên bản dưới các khóa đó.
//     Xác thực cả liên kết flow với installation và lifetime; không cho
//     thay chủ, đổi đời hoặc tái sử dụng FlowID đã đóng.
//   - Reserve khóa ngân sách xuyên flow theo đích và thiết bị, giữ duy
//     nhất challenge và đặt chỗ gửi; VerifyOnce khóa và tiêu bằng chứng
//     độc lập đúng binding, operation và đời. Cả hai chỉ ghi tạm trong
//     giao dịch này, không gửi ra ngoài và không được sống qua callback.
//   - stage đặt điều kiện ghi theo ảnh load, lưu flow và fact bất biến.
//     Không ghi đè operation; begin tạo FlowID duy nhất, resend không
//     tái dùng challenge, verify không thay challenge đã được kiểm.
//     Denied do sai OTP vẫn ghi trừ lượt và tiêu bằng chứng.
type mailTxWrite interface {
	lookup() (mailTxFact, bool, error)
	load() (mailTxLoad, error)
	stage(mailTxFact) error
}

// transact gọi callback đồng bộ đúng một lần, không retry, không giữ
// callback hoặc capability. Lỗi/panic hủy toàn bộ phần chưa cam kết.
// Thành công không stage là giao dịch chỉ đọc. Có stage thì commit nguyên
// tử mọi phần, kiểm lại khóa, phiên bản, quyền, đời, giờ chuẩn, hạn flow,
// hạn challenge đã dùng, hạn PIN và các ràng buộc duy nhất tại commit.
// Kết quả bất định phải trả lỗi, không coi là chưa ghi.
type mailTxWriter interface {
	transact(mailTxKey, func(mailTxWrite) error) error
}

// Cổng đọc độc lập, không đọc phần ghi tạm hay replica có thể trễ.
// Đọc theo operation toàn cục; khóa và xác thực lại chủ, thiết bị, đời,
// quyền, flow và giờ chuẩn cùng biên nhận. Không có quyền thì trả lỗi.
// Chỉ (zero, false, nil) biểu thị chắc chắn không có biên nhận.
type mailTxReader interface {
	readCommitted(mailTxKey) (mailTxRead, bool, error)
}

// hold xác thực nguồn IP/AN và giữ hàng rào giao kết quả cùng đời.
// Việc hủy đồng bộ phải tuần tự hóa với hàng rào này; release đúng một
// lần. Adapter phải bỏ kết quả muộn và không chuyển sang kết nối khác.
// Các khóa ghi/đọc bên trong phải tương thích với hàng rào đang giữ.
type mailTxGuard interface {
	hold(mailTxKey) (release func(), err error)
}

type mailTxPorts struct {
	guard  mailTxGuard
	writer mailTxWriter
	reader mailTxReader
}

type mailTransaction struct {
	key    mailTxKey
	writer mailTxWriter
	reader mailTxReader
	used   bool
	ready  bool
	want   mailTxFact
}

var _ mailPINUnit = (*mailTransaction)(nil)

func mailTxError(err error) error {
	switch err {
	case nil:
		return nil
	case Denied:
		return Denied
	case Stale:
		return Stale
	case Expired:
		return Expired
	case Limited:
		return Limited
	default:
		return Unavailable
	}
}

func (p mailTxPorts) open(k mailTxKey) (*mailTransaction, func(), error) {
	if !k.valid() {
		return nil, nil, Denied
	}
	if p.guard == nil || p.writer == nil || p.reader == nil {
		return nil, nil, Unavailable
	}
	release, err := p.guard.hold(k)
	if err != nil {
		return nil, nil, mailTxError(err)
	}
	if release == nil {
		return nil, nil, Unavailable
	}
	return &mailTransaction{
		key:    k,
		writer: p.writer,
		reader: p.reader,
	}, release, nil
}

// Ba đầu vào đã pin riêng; không giải mã hay đổi action của yêu cầu.
func (p mailTxPorts) begin(k mailTxKey) (mailSchedule, error) {
	if k.q.action != mailBegin {
		return mailSchedule{}, Denied
	}
	return p.send(k)
}

func (p mailTxPorts) resend(k mailTxKey) (mailSchedule, error) {
	if k.q.action != mailResend {
		return mailSchedule{}, Denied
	}
	return p.send(k)
}

func (p mailTxPorts) send(k mailTxKey) (mailSchedule, error) {
	tx, release, err := p.open(k)
	if err != nil {
		return mailSchedule{}, err
	}
	defer release()
	d, err := mailSend(tx, k.q)
	if err != nil {
		return mailSchedule{}, mailTxError(err)
	}
	return d, nil
}

func (p mailTxPorts) verify(k mailTxKey) (MailPIN, error) {
	if k.q.action != mailVerify {
		return MailPIN{}, Denied
	}
	tx, release, err := p.open(k)
	if err != nil {
		return MailPIN{}, err
	}
	defer release()
	pin, err := mailVerifyPIN(tx, k.q)
	if err != nil {
		return MailPIN{}, mailTxError(err)
	}
	return pin, nil
}

// Kiểm hình dạng dữ liệu bền, không chạy lại Issue hoặc VerifyOnce.
func (k mailTxKey) checkFact(c mailTxFact) error {
	q := k.q
	f := c.next
	if c.key != k || f.req != q.request || f.owner != q.owner ||
		f.dest != q.owner.MailRef ||
		!f.MatchesDevice(q.request.Device, q.request.Platform) {
		return Stale
	}
	if q.action == mailVerify {
		if c.dispatch != (Dispatch{}) {
			return Stale
		}
		if c.denied {
			if c.pin != (mailPINRecord{}) || f.Step() != Mail ||
				f.mailOK || f.otp.binding != q.binding() || f.otp.left < 0 {
				return Stale
			}
			return nil
		}
		r := c.pin
		if r.key != q || r.flow != f || r.installation != k.installation ||
			r.lifetime != k.lifetime || r.verifiedAt.IsZero() ||
			!r.verifiedAt.Before(r.until) || r.until.After(q.request.Until) ||
			f.Step() != PIN || !f.mailOK || f.otp != (challenge{}) ||
			f.sends != 0 {
			return Stale
		}
		return nil
	}
	d := c.dispatch
	if c.denied || c.pin != (mailPINRecord{}) ||
		f.Step() != Mail || f.mailOK || d.Scope != q.binding() ||
		f.otp.binding != d.Scope || !f.otp.expires.Equal(d.Expires) ||
		!f.otp.retry.Equal(d.Retry) || d.Expires.IsZero() ||
		d.Retry.IsZero() || d.Expires.After(q.request.Until) {
		return Stale
	}
	return nil
}

func (k mailTxKey) prepare(l mailTxLoad,
	apply func(mailSnapshot) (mailMutation, error)) (mailTxFact, error) {
	q := k.q
	if err := k.live(l.state); err != nil {
		return mailTxFact{}, err
	}
	s := l.state.snapshot()
	if q.action == mailBegin {
		if s.exists {
			return mailTxFact{}, Stale
		}
	} else if !s.exists || !q.matches(s.flow, s) {
		return mailTxFact{}, Stale
	}

	s.limits = l.limits
	switch q.action {
	case mailBegin, mailResend:
		if l.budget == nil {
			return mailTxFact{}, Unavailable
		}
		s.budget = l.budget
	case mailVerify:
		if l.proof == nil {
			return mailTxFact{}, Unavailable
		}
		s.proof = l.proof
	default:
		return mailTxFact{}, Denied
	}

	m, err := apply(s)
	if err != nil {
		return mailTxFact{}, mailTxError(err)
	}
	c := mailTxFact{key: k, next: m.next, dispatch: m.dispatch}
	switch m.outcome {
	case nil:
		if q.action == mailVerify {
			if l.pinUntil.IsZero() || !s.at.Before(l.pinUntil) ||
				l.pinUntil.After(q.request.Until) {
				return mailTxFact{}, Unavailable
			}
			c.pin = mailPINRecord{
				key:          q,
				flow:         m.next,
				installation: k.installation,
				lifetime:     k.lifetime,
				verifiedAt:   s.at,
				until:        l.pinUntil,
			}
		}
	case Denied:
		if q.action != mailVerify || s.flow.otp.left <= 0 ||
			s.flow.otp.binding != q.binding() {
			return mailTxFact{}, Stale
		}
		expect := s.flow
		expect.otp.left--
		if m.next != expect {
			return mailTxFact{}, Stale
		}
		c.denied = true
	default:
		return mailTxFact{}, Unavailable
	}
	if err := k.checkFact(c); err != nil {
		return mailTxFact{}, err
	}
	return c, nil
}

// Không dùng kết quả stage làm bằng chứng commit. Cả replay và lần ghi
// mới đều phải đi qua cùng cổng đọc có quyền.
func (u *mailTransaction) read(want mailTxFact) (mailTxRead, error) {
	k := u.key
	r, found, err := u.reader.readCommitted(k)
	if err != nil {
		return mailTxRead{}, mailTxError(err)
	}
	if !found {
		if r != (mailTxRead{}) {
			return mailTxRead{}, Unavailable
		}
		return mailTxRead{}, Stale
	}
	if !r.committed {
		return mailTxRead{}, Unavailable
	}
	if r.fact != want {
		return mailTxRead{}, Stale
	}
	if err := k.checkFact(r.fact); err != nil {
		return mailTxRead{}, err
	}
	if err := k.live(r.current); err != nil {
		return mailTxRead{}, err
	}
	s := r.current.snapshot()
	if !s.exists || s.flow != r.fact.next || !k.q.matches(s.flow, s) {
		return mailTxRead{}, Stale
	}
	return r, nil
}

func (u *mailTransaction) once(q mailRequest,
	apply func(mailSnapshot) (mailMutation, error)) (mailReceipt, error) {
	if u == nil || u.writer == nil || u.reader == nil {
		return mailReceipt{}, Unavailable
	}
	if u.used || apply == nil || q != u.key.q || !u.key.valid() {
		return mailReceipt{}, Denied
	}
	u.used = true

	var want mailTxFact
	var called, complete, duplicate bool
	err := u.writer.transact(u.key, func(w mailTxWrite) error {
		if called {
			duplicate = true
			return Unavailable
		}
		called = true
		if w == nil {
			return Unavailable
		}
		old, found, err := w.lookup()
		if err != nil {
			return mailTxError(err)
		}
		if found {
			if err := u.key.checkFact(old); err != nil {
				return err
			}
			want = old
			complete = true
			return nil
		}
		if old != (mailTxFact{}) {
			return Unavailable
		}
		l, err := w.load()
		if err != nil {
			return mailTxError(err)
		}
		c, err := u.key.prepare(l, apply)
		if err != nil {
			return err
		}
		if err := w.stage(c); err != nil {
			return mailTxError(err)
		}
		want = c
		complete = true
		return nil
	})
	if err != nil {
		return mailReceipt{}, mailTxError(err)
	}
	if !called || !complete || duplicate {
		return mailReceipt{}, Unavailable
	}

	r, err := u.read(want)
	if err != nil {
		return mailReceipt{}, err
	}
	receipt := mailReceipt{
		key:       r.fact.key.q,
		committed: r.committed,
		current:   r.current.snapshot(),
		dispatch:  r.fact.dispatch,
	}
	if r.fact.denied {
		receipt.outcome = Denied
	}
	u.want = r.fact
	u.ready = true
	return receipt, nil
}

func (u *mailTransaction) committedPIN(q mailRequest) (mailPINRecord, mailSnapshot, error) {
	if u == nil || u.reader == nil {
		return mailPINRecord{}, mailSnapshot{}, Unavailable
	}
	if !u.ready || q != u.key.q || q.action != mailVerify || u.want.denied {
		return mailPINRecord{}, mailSnapshot{}, Denied
	}
	u.ready = false
	r, err := u.read(u.want)
	if err != nil {
		return mailPINRecord{}, mailSnapshot{}, err
	}
	record := r.fact.pin
	s := r.current.snapshot()
	if s.at.Before(record.verifiedAt) {
		return mailPINRecord{}, mailSnapshot{}, Stale
	}
	if !s.at.Before(record.until) {
		return mailPINRecord{}, mailSnapshot{}, Expired
	}
	pin := MailPIN{record: record}
	if !pin.Matches(s.at, s.flow, s.owner, s.platform, s.device,
		q.request.FlowID, q.challengeID, q.operation,
		u.key.installation, u.key.lifetime) {
		return mailPINRecord{}, mailSnapshot{}, Stale
	}
	return record, s, nil
}
