// N: server/internal/identity/mail_pin.go
package identity

import "time"

// Đọc cùng sổ giao dịch; không lấy định danh từ client.
type mailPINRecord struct {
	key                    mailRequest
	flow                   Flow
	installation, lifetime string
	verifiedAt, until      time.Time
}

type mailPINUnit interface {
	mailUnit
	// Đọc đúng cam kết Verify thành công và kiểm lại đời kết nối
	// còn hiệu lực, chủ và thiết bị dưới cùng khóa khi giao kết quả.
	committedPIN(mailRequest) (mailPINRecord, mailSnapshot, error)
}

// MailPIN chỉ là vật chứng nội bộ cho bước PIN.
type MailPIN struct {
	record mailPINRecord
}

type mailSchedule struct {
	expires, retry time.Time
}

func mailSend(tx mailUnit, q mailRequest) (mailSchedule, error) {
	if q.action != mailBegin && q.action != mailResend {
		return mailSchedule{}, Denied
	}
	d, _, err := mailLogin(tx, q)
	if err != nil {
		return mailSchedule{}, err
	}
	return mailSchedule{expires: d.Expires, retry: d.Retry}, nil
}

func mailVerifyPIN(tx mailPINUnit, q mailRequest) (MailPIN, error) {
	if tx == nil {
		return MailPIN{}, Unavailable
	}
	if q.action != mailVerify {
		return MailPIN{}, Denied
	}
	_, f, err := mailLogin(tx, q)
	if err != nil {
		return MailPIN{}, err
	}
	r, s, err := tx.committedPIN(q)
	if err != nil {
		return MailPIN{}, err
	}
	if r.key != q || r.flow != f || !s.exists || s.flow != f {
		return MailPIN{}, Stale
	}
	if err := q.live(s); err != nil {
		return MailPIN{}, err
	}
	p := MailPIN{record: r}
	if !p.Matches(s.at, s.flow, s.owner, s.platform, s.device,
		q.request.FlowID, q.challengeID, q.operation,
		r.installation, r.lifetime) {
		return MailPIN{}, Stale
	}
	return p, nil
}

// Matches chỉ nhận dữ liệu hiện hành từ sổ đã khóa trong Unit.
// Challenge và operation thuộc lần Verify, không phải lần nhập PIN.
func (p MailPIN) Matches(at time.Time, f Flow, owner Owner,
	platform Platform, device, flowID, challengeID, operation,
	installation, lifetime string) bool {
	r := p.record
	q := r.key
	return q.action == mailVerify && q.valid() &&
		!at.IsZero() && !r.verifiedAt.IsZero() &&
		!at.Before(r.verifiedAt) && at.Before(r.until) &&
		!r.until.After(q.request.Until) &&
		installation != "" && installation == r.installation &&
		lifetime != "" && lifetime == r.lifetime &&
		challengeID == q.challengeID && operation == q.operation &&
		flowID == q.request.FlowID && device == q.request.Device &&
		platform == q.request.Platform && owner == q.owner &&
		f == r.flow && f.req == q.request && f.owner == owner &&
		f.dest == owner.MailRef && f.req.Purpose == Login &&
		f.mailOK && f.Step() == PIN && f.MatchesDevice(device, platform) &&
		f.CanEnterPIN(at, owner, device)
}
