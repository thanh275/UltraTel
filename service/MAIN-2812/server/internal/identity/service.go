package identity

import (
	"errors"
	"regexp"
	"strings"
	"time"
)

var (
	Denied      = errors.New("denied")
	Expired     = errors.New("expired")
	Limited     = errors.New("limited")
	Stale       = errors.New("stale")
	Unavailable = errors.New("unavailable")
)

type Platform string

func (p Platform) Mobile() bool  { return p == "IP" || p == "AN" || p == "TA" || p == "PA" }
func (p Platform) Desktop() bool { return p == "MC" || p == "WN" || p == "WB" }

type Purpose string

const (
	Login    Purpose = "login"
	Signup   Purpose = "signup"
	Replace  Purpose = "new_owner"
	Phone    Purpose = "change_phone"
	Email    Purpose = "change_email"
	OpenPIN  Purpose = "change_open"
	ErasePIN Purpose = "change_erase"
	Link     Purpose = "qr"
)

type Step string

const (
	SMS       Step = "sms"
	Mail      Step = "email"
	Profile   Step = "profile"
	Pending   Step = "pending"
	PIN       Step = "pin"
	Edit      Step = "edit"
	Done      Step = "done"
	Cancelled Step = "cancelled"
)

// Trusted snapshots, not wire payloads. References are opaque, not user secrets.
type Owner struct {
	ID, PhoneRef, MailRef          string
	Generation, Revision, PinEpoch uint64
}

func (o Owner) valid() bool {
	return o.ID != "" && o.PhoneRef != "" && o.MailRef != "" && o.Generation > 0 && o.Revision > 0 && o.PinEpoch > 0
}

type Request struct {
	FlowID, Device, PhoneRef string
	Platform                 Platform
	Purpose                  Purpose
	Until                    time.Time
}
type Flow struct {
	req           Request
	owner         Owner
	step          Step
	dest          string
	otp           challenge
	sends         int
	smsOK, mailOK bool
	candidate     Registration
	session       string
	grantEpoch    uint64
}

func (f Flow) Step() Step { return f.step }
func (f Flow) valid(at time.Time) bool {
	return !at.IsZero() && at.Before(f.req.Until) && f.req.FlowID != "" && f.req.Device != "" && f.step != Done && f.step != Cancelled
}
func (f *Flow) Cancel() {
	if f.step != Done {
		*f = Flow{step: Cancelled}
	}
}
func Start(at time.Time, r Request, o Owner) (Flow, error) {
	f := Flow{req: r, owner: o}
	if !f.valid(at) || r.PhoneRef == "" || (!r.Platform.Mobile() && !r.Platform.Desktop()) {
		return Flow{}, Denied
	}
	switch r.Purpose {
	case Login:
		if !o.valid() || r.PhoneRef != o.PhoneRef {
			return Flow{}, Denied
		}
		f.step = Mail
		f.dest = o.MailRef
	case Signup, Replace:
		if !r.Platform.Mobile() || (r.Purpose == Signup && o != (Owner{})) || (r.Purpose == Replace && (!o.valid() || r.PhoneRef != o.PhoneRef)) {
			return Flow{}, Denied
		}
		f.step = SMS
		f.dest = r.PhoneRef
	default:
		return Flow{}, Denied
	}
	return f, nil
}

// A fresh, purpose-bound grant after PIN is required for edits, never OTP alone.
type Grant struct {
	Owner                           Owner
	Device, Session, Target, FlowID string
	Epoch                           uint64
	Purpose                         Purpose
	Until                           time.Time
}

func BeginEdit(at time.Time, r Request, g Grant) (Flow, error) {
	f := Flow{req: r, owner: g.Owner, session: g.Session, grantEpoch: g.Epoch, step: Mail, dest: g.Owner.MailRef}
	if !f.valid(at) || (!r.Platform.Mobile() && !r.Platform.Desktop()) || !g.Owner.valid() || r.FlowID != g.FlowID || g.Device != r.Device || g.Session == "" || g.Epoch == 0 || g.Purpose != r.Purpose || g.Until.Before(r.Until) {
		return Flow{}, Denied
	}
	switch r.Purpose {
	case Phone, Email:
		if g.Target == "" {
			return Flow{}, Denied
		}
		f.dest = g.Target
		if r.Purpose == Phone {
			f.step = SMS
		}
	case OpenPIN, ErasePIN:
	default:
		return Flow{}, Denied
	}
	return f, nil
}

// For registration only; replacement via telephone cannot replace the login email proof.
func (f *Flow) BindMail(at time.Time, ref string) error {
	if !f.valid(at) || !f.smsOK || f.step != Mail || f.dest != "" || ref == "" {
		return Denied
	}
	f.dest = ref
	return nil
}

type Registration struct{ DisplayName, Username, NewID string }
type Policy struct {
	Mode                      string
	InvitationValid, Approved bool
}

// The credential authority binds its result to this registration, both confirmed
// six-digit roles, device and purpose. It must never return either PIN here.
type EnrollmentAuthority interface {
	ValidatePair(Request, Registration, string) error
	ValidateRotation(Grant, uint64) error
}
type Commit struct {
	New        Owner
	Supersedes string
	Profile    Registration
	FlowID     string
	RevokeOld  bool
}

var registrationUsername = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]{4,31}$`)

func validRegistrationUsername(username string) bool {
	if !registrationUsername.MatchString(username) {
		return false
	}
	k := strings.ToLower(username)
	return k != "admin" && k != "support" && k != "ultratel"
}

// Returns an intent. Commit the intent and the flow in ONE version-checked transaction.
func (f *Flow) CompleteRegistration(at time.Time, old Owner, r Registration, policy Policy, authority EnrollmentAuthority) (Commit, error) {
	if !f.valid(at) || old != f.owner || !f.req.Platform.Mobile() || !f.smsOK || !f.mailOK || (f.step != Profile && f.step != Pending) || (f.req.Purpose != Signup && f.req.Purpose != Replace) || strings.TrimSpace(r.DisplayName) == "" || !validRegistrationUsername(r.Username) || r.NewID == "" || r.NewID == old.ID {
		return Commit{}, Denied
	}
	if f.step == Pending && (r != f.candidate || policy.Mode != "approval") {
		return Commit{}, Stale
	}
	if authority == nil {
		return Commit{}, Unavailable
	}
	if err := authority.ValidatePair(f.req, r, f.dest); err != nil {
		return Commit{}, Denied
	}
	switch policy.Mode {
	case "public":
	case "invitation":
		if !policy.InvitationValid {
			return Commit{}, Denied
		}
	case "approval":
		if !policy.Approved {
			f.step = Pending
			f.candidate = r
			return Commit{}, nil
		}
	default:
		return Commit{}, Denied
	}
	next := Owner{ID: r.NewID, PhoneRef: f.req.PhoneRef, MailRef: f.dest, Generation: 1, PinEpoch: 1, Revision: 1}
	if !next.valid() {
		return Commit{}, Denied
	}
	f.step = Done
	return Commit{New: next, Supersedes: old.ID, RevokeOld: old.ID != "", Profile: r, FlowID: f.req.FlowID}, nil
}
func (f *Flow) Change(at time.Time, current Owner, g Grant, authority EnrollmentAuthority) (Owner, error) {
	if !f.valid(at) || f.step != Edit || f.owner != current || g.Owner != current || f.session == "" || f.session != g.Session || f.grantEpoch != g.Epoch || g.Device != f.req.Device || g.FlowID != f.req.FlowID || g.Purpose != f.req.Purpose || !at.Before(g.Until) {
		return current, Denied
	}
	next := current
	switch g.Purpose {
	case Phone:
		if !f.smsOK || f.dest != g.Target {
			return current, Denied
		}
		next.PhoneRef = g.Target
	case Email:
		if !f.mailOK || f.dest != g.Target {
			return current, Denied
		}
		next.MailRef = g.Target
	case OpenPIN, ErasePIN:
		if !f.mailOK || f.dest != current.MailRef || authority == nil || authority.ValidateRotation(g, current.PinEpoch) != nil {
			return current, Denied
		}
		next.PinEpoch++
	default:
		return current, Denied
	}
	next.Revision++
	if !next.valid() {
		return current, Denied
	}
	f.step = Done
	return next, nil
}
func (f Flow) CanEnterPIN(at time.Time, o Owner, device string) bool {
	return f.valid(at) && f.step == PIN && device == f.req.Device && o.valid() && o == f.owner && ((f.req.Purpose == Login && f.mailOK) || f.req.Purpose == Link)
}
func (f *Flow) Consume(at time.Time, o Owner, device string) error {
	if !f.CanEnterPIN(at, o, device) {
		return Denied
	}
	f.step = Done
	return nil
}

// Keep the registration and session bound to the original device and client class.
func (f Flow) MatchesDevice(device string, platform Platform) bool {
	return device != "" && f.req.Device == device && f.req.Platform == platform && (platform.Mobile() || platform.Desktop())
}
