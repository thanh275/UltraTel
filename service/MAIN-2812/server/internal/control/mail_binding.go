// N: server/internal/control/mail_binding.go
package control

import (
	"time"

	"ultratel.local/chat/internal/access"
	"ultratel.local/chat/internal/devices"
	"ultratel.local/chat/internal/identity"
)

// Chỉ dựng từ sổ Verify và DeviceBinding đã xác thực.
type mailBinding struct {
	input                    Input
	owner                    identity.Owner
	installation, lifetime   string
	flowID, challenge, verify string
}

type mailReceipt struct {
	key   mailBinding
	reply Result
}

// Cổng nội bộ của giao dịch A3. Khóa bao trùm cả lần đọc giao kết quả.
// live kiểm quyền, đời kết nối và phiên canonical; không dựa vào ACK.
// lookup phân biệt chưa ghi với xung đột ID, không yêu cầu Flow còn PIN.
// commit ghi nguyên tử Next, Outbox và receipt; close hủy phần chưa ghi.
type mailLedger interface {
	live(mailBinding) (Snapshot, time.Time, error)
	lookup(mailBinding) (mailReceipt, bool, error)
	commit(mailBinding, Mutation) error
	close()
}

type mailUnit struct {
	tx   mailLedger
	key  mailBinding
	pin  identity.MailPIN
	used bool
}

func (b mailBinding) valid() bool {
	i := b.input
	p := i.Info.Platform
	return i.Scope.Valid() && i.Scope.Account == b.owner.ID &&
		i.Scope.Generation == b.owner.Generation &&
		i.Scope.PinEpoch == b.owner.PinEpoch &&
		(p == "IP" || p == "AN") &&
		i.Current == (devices.Ticket{}) && i.NewSession != "" &&
		i.Operation != "" && b.verify != "" && i.Operation != b.verify &&
		b.installation != "" && b.lifetime != "" &&
		b.flowID != "" && b.challenge != ""
}

func (u *mailUnit) current() (Snapshot, time.Time, error) {
	s, at, err := u.tx.live(u.key)
	if err != nil {
		return Snapshot{}, time.Time{}, err
	}
	i := u.key.input
	if at.IsZero() || s.Registry.Owner != u.key.owner ||
		s.Registry.Scope(i.Scope.Device) != i.Scope {
		return Snapshot{}, time.Time{}, identity.Stale
	}
	return s, at, nil
}

func mailResult(r Result, i Input) bool {
	if r.Status == access.Open {
		return r.Restart == nil && r.Until.IsZero() &&
			r.Ticket.Scope == i.Scope && r.Ticket.Session == i.NewSession &&
			r.Ticket.Epoch != 0
	}
	if r.Ticket != (devices.Ticket{}) {
		return false
	}
	if r.Status == access.Restart {
		return r.Restart != nil &&
			*r.Restart == (access.Request{Scope: i.Scope, Operation: i.Operation})
	}
	return r.Restart == nil && (r.Status == access.Wrong ||
		r.Status == access.Timed || r.Status == access.RemoteLocked)
}

func sameMailResult(a, b Result) bool {
	if a.Status != b.Status || a.Ticket != b.Ticket || !a.Until.Equal(b.Until) {
		return false
	}
	if a.Restart == nil || b.Restart == nil {
		return a.Restart == b.Restart
	}
	return *a.Restart == *b.Restart
}

func copyMailResult(r Result) Result {
	if r.Restart != nil {
		q := *r.Restart
		r.Restart = &q
	}
	return r
}

func (u *mailUnit) deliver(want Result) (Result, error) {
	c, ok, err := u.tx.lookup(u.key)
	if err != nil {
		return Result{}, err
	}
	i := u.key.input
	if !ok || c.key != u.key || !mailResult(c.reply, i) ||
		!sameMailResult(c.reply, want) {
		return Result{}, identity.Stale
	}
	s, at, err := u.current()
	if err != nil {
		return Result{}, err
	}
	if c.reply.Status == access.Open && !s.Registry.Authorize(c.reply.Ticket, at) {
		return Result{}, identity.Denied
	}
	return copyMailResult(c.reply), nil
}

func (u *mailUnit) Once(i Input, apply func(Snapshot, time.Time) (Mutation, error)) (Result, error) {
	if u.used || i != u.key.input || apply == nil {
		return Result{}, identity.Denied
	}
	u.used = true
	b := u.key
	if _, _, err := u.current(); err != nil {
		return Result{}, err
	}
	c, found, err := u.tx.lookup(b)
	if err != nil {
		return Result{}, err
	}
	if found {
		if c.key != b {
			return Result{}, identity.Stale
		}
		return u.deliver(copyMailResult(c.reply))
	}

	s, at, err := u.current()
	if err != nil {
		return Result{}, err
	}
	for _, d := range s.Registry.Machines {
		if d.Session == i.NewSession {
			return Result{}, identity.Stale
		}
	}
	if !u.pin.Matches(at, s.Flow, s.Registry.Owner, i.Info.Platform,
		i.Scope.Device, b.flowID, b.challenge, b.verify,
		b.installation, b.lifetime) {
		return Result{}, identity.Stale
	}
	m, err := apply(s, at)
	if err != nil {
		return Result{}, err
	}
	if !mailResult(m.Reply, i) {
		return Result{}, identity.Stale
	}
	want := copyMailResult(m.Reply)
	if err := u.tx.commit(b, m); err != nil {
		return Result{}, err
	}
	return u.deliver(want)
}

// proof gắn riêng với lần nhập PIN, không phải operation Verify.
func mailUnlock(tx mailLedger, b mailBinding, pin identity.MailPIN, proof access.Verifier) (Result, error) {
	if tx == nil {
		return Result{}, identity.Unavailable
	}
	defer tx.close()
	if !b.valid() || proof == nil {
		return Result{}, identity.Denied
	}
	return Unlock(&mailUnit{tx: tx, key: b, pin: pin}, b.input, proof)
}
