// N: server/internal/control/mail_admission.go
package control

import (
	"ultratel.local/chat/internal/access"
	"ultratel.local/chat/internal/identity"
)

// Chỉ nguồn bảo vệ dựng khóa từ DeviceBinding cùng đời, quyền A3,
// chủ, thiết bị, installation và cam kết flow/challenge/Verify.
// Operation PIN độc lập với Verify. NewSession do nguồn phiên độc lập
// cấp một lần; đọc lại phải giữ nguyên toàn bộ khóa ban đầu.
//
// hold xác thực lại khóa và giữ hàng rào của chủ, tuần tự hóa với
// hủy đồng bộ, đổi đời và thu hồi quyền cho tới khi release.
// Kể cả khi trả lỗi, mọi tài nguyên khác nil đều thuộc bên nhận.
type mailAdmissionSource interface {
	hold(mailBinding) (mailDelivery, error)
}

// Các giao dịch bên trong tương thích với hàng rào, không sở hữu nó.
// fresh nhận MailPIN thật đã chuyển giao sau Verify và Verifier
// ghim đúng Scope, Operation PIN và chính sách hiện hành.
// read chỉ mở giao dịch đọc bền, không dùng bản ghi tạm hay replica
// trễ; lookup theo operation toàn cục, không đòi Flow còn ở bước PIN.
// Cả hai trả khóa canonical dưới khóa giao dịch để đối chiếu.
//
// give kiểm lại quyền, chủ, thiết bị và đời ngay khi giao đồng bộ
// cho đúng kết nối; bỏ kết quả muộn, không chuyển tiếp hay xếp lại.
// ACK không thay thế cam kết bền hoặc việc giao kết quả.
// release không đóng giao dịch và chỉ được gọi một lần.
type mailDelivery interface {
	fresh(mailBinding) (mailLedger, mailBinding, identity.MailPIN, access.Verifier, error)
	read(mailBinding) (mailLedger, mailBinding, error)
	give(mailBinding, Result) error
	release()
}

// Một lượt nội bộ, dùng chung chốt kể cả khi sao chép giá trị.
// Nguồn không cấp lại lượt ghi cho operation đã dùng hoặc chưa rõ.
type mailAdmission struct {
	source mailAdmissionSource
	key    mailBinding
	used   chan struct{}
}

func newMailAdmission(source mailAdmissionSource, key mailBinding) *mailAdmission {
	return &mailAdmission{
		source: source,
		key:    key,
		used:   make(chan struct{}, 1),
	}
}

func mailAdmissionError(err error) error {
	switch err {
	case nil:
		return nil
	case identity.Denied:
		return identity.Denied
	case identity.Stale:
		return identity.Stale
	case identity.Expired:
		return identity.Expired
	default:
		return identity.Unavailable
	}
}

func (a *mailAdmission) admit() error {
	return a.run(mailAdmissionFresh)
}

func (a *mailAdmission) reconcile() error {
	return a.run(mailAdmissionRead)
}

func (a *mailAdmission) run(
	take func(mailDelivery, mailBinding) (Result, error),
) error {
	if a == nil || a.used == nil || a.source == nil || take == nil {
		return identity.Unavailable
	}
	select {
	case a.used <- struct{}{}:
	default:
		return identity.Denied
	}

	b := a.key
	if !b.valid() || b.owner.PhoneRef == "" ||
		b.owner.MailRef == "" || b.owner.Revision == 0 {
		return identity.Denied
	}

	d, err := a.source.hold(b)
	if d != nil {
		defer d.release()
	}
	if err != nil {
		return mailAdmissionError(err)
	}
	if d == nil {
		return identity.Unavailable
	}

	r, err := take(d, b)
	if err != nil {
		return mailAdmissionError(err)
	}
	if !mailResult(r, b.input) {
		return identity.Stale
	}
	return mailAdmissionError(d.give(b, copyMailResult(r)))
}

func mailAdmissionFresh(d mailDelivery, b mailBinding) (Result, error) {
	tx, key, pin, proof, err := d.fresh(b)
	if err != nil {
		if tx != nil {
			tx.close()
		}
		return Result{}, mailAdmissionError(err)
	}
	if tx == nil {
		return Result{}, identity.Unavailable
	}
	if key != b {
		tx.close()
		return Result{}, identity.Stale
	}
	var empty identity.MailPIN
	if pin == empty || proof == nil {
		tx.close()
		return Result{}, identity.Denied
	}

	// Chuyển quyền đóng duy nhất cho F0; hàng rào vẫn thuộc run.
	return mailUnlock(tx, b, pin, proof)
}

func mailAdmissionRead(d mailDelivery, b mailBinding) (Result, error) {
	tx, key, err := d.read(b)
	if tx != nil {
		defer tx.close()
	}
	if err != nil {
		return Result{}, mailAdmissionError(err)
	}
	if tx == nil {
		return Result{}, identity.Unavailable
	}
	if key != b {
		return Result{}, identity.Stale
	}

	u := mailUnit{tx: tx, key: b, used: true}
	if _, _, err := u.current(); err != nil {
		return Result{}, mailAdmissionError(err)
	}
	c, found, err := tx.lookup(b)
	if err != nil {
		return Result{}, mailAdmissionError(err)
	}
	if !found {
		return Result{}, identity.Unavailable
	}
	if c.key != b || !mailResult(c.reply, b.input) {
		return Result{}, identity.Stale
	}
	return u.deliver(copyMailResult(c.reply))
}
