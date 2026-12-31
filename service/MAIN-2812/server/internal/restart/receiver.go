// N1 — server/internal/restart/receiver.go
package restart

import (
	a "ultratel.local/chat/internal/access"
	c "ultratel.local/chat/internal/chatcore"
)

// Ghim bất biến do nguồn bảo vệ cấp, không dựng từ DTO.
// issued định danh bản cấp gốc, không phải con trỏ head.
// binding thay đổi với mỗi đời kết nối.
type receiverPin struct {
	original     a.Request
	installation string
	issued       string
	binding      string
	authority    string
}

func (p receiverPin) valid() bool {
	return p.original.Scope.Valid() &&
		p.original.Operation != "" &&
		p.installation != "" &&
		p.issued != "" &&
		p.binding != "" &&
		p.authority != ""
}

type receiverOutcome uint8

const (
	receiverHold receiverOutcome = iota
	receiverCommitted
	receiverTerminal
	receiverLockUnknown
	receiverEligible
	receiverAbsent
)

// Internal result for the protected binding only. Never serialize this struct.
// Only a verified commit carries the original stored receipt. The receiving
// adapter must recheck the binding, installation and exact pending command
// at delivery and resolve its durable receipt reference, never synthesize it.
// No admission ticket, stamp, registry, history or key is returned.
type receiverResult struct {
	outcome receiverOutcome
	receipt a.Receipt
}

// Mỗi capability thuộc đúng một quyền và một đời binding.
// Current kiểm nguyên tử quyền, đời, ghim gốc và head tương ứng.
// Không suy quyền hiện tại từ việc lệnh từng được xác thực.
type receiverAuthority interface {
	Pin() (receiverPin, error)
	Current(receiverPin) bool
}

// Snapshot chỉ đọc, nhất quán, gắn với đúng pin.
// VerifyOrigin và Lookup không được mở snapshot khác.
type receiverRead interface {
	VerifyOrigin(a.Request) error
	Lookup(a.Request) (orderedResult, error)
}

// Capability đối soát không có cổng bằng chứng hay cổng ghi.
// Read gọi callback đúng một lần, đồng bộ, có giới hạn chờ.
type receiverRecovery interface {
	receiverAuthority
	Read(receiverPin, func(receiverRead) error) error
}

// Evidence chỉ đọc hai bằng chứng độc lập trong cùng snapshot.
// Không gọi LockOrdered, không chuẩn bị chuyển đổi hay ghi terminal.
type receiverFreshRead interface {
	receiverRead
	Evidence(a.Request) (orderedSnapshot, error)
}

// Fresh chỉ chấp nhận head fresh khớp bản cấp gốc.
// Quyền này không thay thế quyền phát một lần.
type receiverFresh interface {
	receiverAuthority
	Fresh(receiverPin, func(receiverFreshRead) error) error
}

// Quyền được cấp riêng sau CAS bền fresh -> dispatched.
// Không lấy quyền từ receiverEligible hoặc từ dữ liệu phía gọi.
type receiverPermit struct {
	pin  receiverPin
	once string
}

// Consume phải tiêu quyền một lần một cách nguyên tử và bền,
// kể cả khi mất phản hồi hoặc giao dịch sau đó không thành công.
// Không cấp lại quyền qua rebind, restart hay đối soát.
type receiverDispatch interface {
	receiverAuthority
	Consume(receiverPin) (receiverPermit, receiverTransaction, error)
}

// OnceAuthorized cung cấp giao dịch theo hợp đồng orderedStore.Once.
// Phải kiểm quyền đã tiêu đúng lần phát, ghim, installation, binding
// và head dispatched trong giao dịch, tuần tự hóa với việc thu hồi.
// Không được dùng lại permit để mở một giao dịch thứ hai.
type receiverTransaction interface {
	OnceAuthorized(receiverPermit, func(receiverAuthorizedTx) (orderedResult, error)) (orderedResult, error)
}

type receiverAuthorizedTx interface {
	orderedTx
	Authorize(receiverPermit) error
}

type receiverStore struct {
	permit receiverPermit
	source receiverTransaction
}

func (db receiverStore) Once(
	req a.Request,
	fn func(orderedTx) (orderedResult, error),
) (orderedResult, error) {
	none := orderedResult{}
	p := db.permit
	if db.source == nil || fn == nil || !p.pin.valid() ||
		p.once == "" || p.pin.original != req {
		return none, c.Denied
	}
	return db.source.OnceAuthorized(p, func(tx receiverAuthorizedTx) (orderedResult, error) {
		if tx == nil {
			return none, c.Unavailable
		}
		if err := tx.Authorize(p); err != nil {
			return none, err
		}
		return fn(tx)
	})
}

func receiverPinned(src receiverAuthority) (receiverPin, bool) {
	if src == nil {
		return receiverPin{}, false
	}
	p, err := src.Pin()
	if err != nil || !p.valid() || !src.Current(p) {
		return receiverPin{}, false
	}
	return p, true
}

func receiverReturn(
	src receiverAuthority,
	p receiverPin,
	out receiverOutcome,
	receipt a.Receipt,
) receiverResult {
	if src == nil || !p.valid() || !src.Current(p) {
		return receiverResult{}
	}
	switch out {
	case receiverCommitted:
		if !validOrderedResult(p.original, orderedResult{status: orderedCommitted, request: p.original, receipt: receipt}) {
			return receiverResult{}
		}
	case receiverAbsent, receiverTerminal, receiverLockUnknown, receiverEligible:
		if receipt != (a.Receipt{}) {
			return receiverResult{}
		}
	default:
		return receiverResult{}
	}
	return receiverResult{outcome: out, receipt: receipt}
}

func receiverRecorded(req a.Request, r orderedResult) receiverOutcome {
	if !validOrderedResult(req, r) {
		return receiverHold
	}
	switch r.status {
	case orderedCommitted:
		return receiverCommitted
	case orderedStopped:
		return receiverTerminal
	default:
		return receiverHold
	}
}

// Chỉ vắng có thẩm quyền, đúng lệnh và không có biên nhận
// mới được phân biệt với lỗi hoặc bản ghi không nhất quán.
func receiverLookup(
	view receiverRead,
	req a.Request,
	stored *a.Receipt,
) (receiverOutcome, error) {
	if view == nil || stored == nil || *stored != (a.Receipt{}) {
		return receiverHold, c.Unavailable
	}
	if err := view.VerifyOrigin(req); err != nil {
		return receiverHold, err
	}
	r, err := view.Lookup(req)
	if err != nil {
		return receiverHold, err
	}
	switch r.status {
	case orderedCommitted, orderedStopped:
		out := receiverRecorded(req, r)
		if out == receiverHold {
			return receiverHold, c.Stale
		}
		if out == receiverCommitted {
			*stored = r.receipt
		}
		return out, nil
	case orderedAbsent:
		if r.request != req || r.receipt != (a.Receipt{}) {
			return receiverHold, c.Stale
		}
		return receiverAbsent, nil
	default:
		return receiverHold, c.Unavailable
	}
}

// Đối soát sau gián đoạn: không phân loại để phát,
// không tiêu quyền, không gọi giao dịch, không phát lại.
func recoverOrdered(src receiverRecovery) receiverResult {
	p, ok := receiverPinned(src)
	if !ok {
		return receiverResult{}
	}

	called, duplicate := false, false
	out := receiverHold
	var stored a.Receipt
	err := src.Read(p, func(view receiverRead) error {
		if called {
			duplicate = true
			return c.Unavailable
		}
		called = true
		if !src.Current(p) {
			return c.Stale
		}
		found, err := receiverLookup(view, p.original, &stored)
		if err != nil {
			return err
		}
		out = found
		return nil
	})
	if err != nil || !called || duplicate {
		return receiverResult{}
	}
	switch out {
	case receiverCommitted, receiverTerminal, receiverAbsent:
		return receiverReturn(src, p, out, stored)
	default:
		return receiverResult{}
	}
}

// Phân loại chỉ đọc; không thay thế resolveOrdered tại commit.
func receiverClassify(req a.Request, x orderedSnapshot) receiverOutcome {
	original := req.Scope
	current := x.current
	reg := x.state.Registry
	dev, ok := reg.Machines[original.Device]

	if x.original != req || !original.Valid() || req.Operation == "" ||
		!current.Valid() ||
		current.Account != original.Account ||
		current.Generation != original.Generation ||
		current.Device != original.Device ||
		current != reg.Scope(original.Device) ||
		current.PinEpoch < original.PinEpoch ||
		!ok || dev.ID != original.Device || !x.actorCurrent(req) {
		return receiverHold
	}

	// R2.1: thứ tự khóa được xét trước bằng chứng PIN.
	switch x.remote {
	case remoteAbsent:
		if dev.Remote {
			return receiverHold
		}
	case beforeRemote:
		if !dev.Remote {
			return receiverHold
		}
	case afterRemote:
		return receiverHold
	case remoteUnordered:
		if !dev.Remote {
			return receiverHold
		}
		// R2LockUnknown: chỉ thị khóa đúng máy thuộc pin hiện tại.
		// Không phải terminal đã lưu, không được chuyển sang A4.
		return receiverLockUnknown
	default:
		return receiverHold
	}

	// R2.2 B: phải có bằng chứng khẳng định, không suy từ epoch.
	switch x.erase {
	case eraseCurrent:
		if current.PinEpoch != original.PinEpoch {
			return receiverHold
		}
	case beforeEraseChange:
		if current.PinEpoch <= original.PinEpoch {
			return receiverHold
		}
	case afterEraseChange, eraseUnproven:
		return receiverHold
	default:
		return receiverHold
	}
	return receiverEligible
}

// Tra lệnh mới. Kết quả đủ điều kiện không phải biên nhận
// và không mang capability ghi.
func lookupFreshOrdered(src receiverFresh) receiverResult {
	p, ok := receiverPinned(src)
	if !ok {
		return receiverResult{}
	}

	called, duplicate := false, false
	out := receiverHold
	var stored a.Receipt
	err := src.Fresh(p, func(view receiverFreshRead) error {
		if called {
			duplicate = true
			return c.Unavailable
		}
		called = true
		if view == nil || !src.Current(p) {
			return c.Stale
		}
		found, err := receiverLookup(view, p.original, &stored)
		if err != nil {
			return err
		}
		if found != receiverAbsent {
			out = found
			return nil
		}
		if !src.Current(p) {
			return c.Stale
		}
		x, err := view.Evidence(p.original)
		if err != nil {
			return err
		}
		out = receiverClassify(p.original, x)
		return nil
	})
	if err != nil || !called || duplicate {
		return receiverResult{}
	}
	switch out {
	case receiverCommitted, receiverTerminal,
		receiverLockUnknown, receiverEligible:
		return receiverReturn(src, p, out, stored)
	default:
		return receiverResult{}
	}
}

// Chỉ caller có capability phát lần đầu mới vào được đường này.
// commitOrdered xác thực lại nguồn, biên nhận và bằng chứng tại
// giao dịch; không chuyển sang CommitRestart khi có lỗi.
func dispatchOrdered(src receiverDispatch) receiverResult {
	p, ok := receiverPinned(src)
	if !ok {
		return receiverResult{}
	}

	permit, tx, err := src.Consume(p)
	if err != nil || tx == nil || permit.pin != p ||
		permit.once == "" || !src.Current(p) {
		return receiverResult{}
	}

	db := receiverStore{permit: permit, source: tx}
	r, err := commitOrdered(db, p.original)
	if err != nil {
		return receiverResult{}
	}
	out := receiverRecorded(p.original, r)
	if out != receiverCommitted && out != receiverTerminal {
		return receiverResult{}
	}
	return receiverReturn(src, p, out, r.receipt)
}
