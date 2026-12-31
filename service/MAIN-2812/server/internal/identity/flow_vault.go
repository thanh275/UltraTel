package identity

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

// FlowVaultDDL is provisioned offline. Preserve terminal rows to prevent reuse.
const FlowVaultDDL = `CREATE TABLE authority.entry_flow (
 environment text NOT NULL CHECK(environment ~ '^[A-Za-z0-9_-]{1,96}$'),
 flow_id text NOT NULL CHECK(flow_id ~ '^[A-Za-z0-9_-]{1,96}$'),
 version bigint NOT NULL CHECK(version BETWEEN 1 AND 9007199254740991),
 terminal boolean NOT NULL,
 sealed bytea NOT NULL CHECK(octet_length(sealed) BETWEEN 1 AND 131072),
 PRIMARY KEY(environment,flow_id)
);
REVOKE ALL ON TABLE authority.entry_flow FROM PUBLIC;`

// Seal and Open are the supervisor's authenticated, local protection service.
// Arguments are canonical associated data then payload. They must not retain
// inputs. The caller locks exact current owner, installation and policy first.
type FlowVault struct {
	Environment string
	Seal, Open  func(context.Context, []byte, []byte) ([]byte, error)
}

type flowRecord struct {
	Format         int
	Request        Request
	Owner          Owner
	Step           Step
	Destination    string
	Binding        Binding
	Expires, Retry time.Time
	Left, Sends    int
	SMSOK, MailOK  bool
	Candidate      Registration
	Session        string
	GrantEpoch     uint64
}

func flowUTC(t time.Time) time.Time { return t.UTC().Truncate(time.Microsecond) }
func snapshotFlow(f Flow) flowRecord {
	req := f.req
	req.Until = flowUTC(req.Until)
	return flowRecord{1, req, f.owner, f.step, f.dest, f.otp.binding, flowUTC(f.otp.expires), flowUTC(f.otp.retry), f.otp.left, f.sends, f.smsOK, f.mailOK, f.candidate, f.session, f.grantEpoch}
}

func (r flowRecord) flow() Flow {
	return Flow{req: r.Request, owner: r.Owner, step: r.Step, dest: r.Destination,
		otp: challenge{r.Binding, r.Expires, r.Retry, r.Left}, sends: r.Sends, smsOK: r.SMSOK,
		mailOK: r.MailOK, candidate: r.Candidate, session: r.Session, grantEpoch: r.GrantEpoch}
}

var flowRef = regexp.MustCompile(`^[A-Za-z0-9_-]{1,96}$`)

// MatchesPINClass excludes the separate IP/AN mobile mail authority and
// binds a claimed QR to the desktop that owns the protected flow.
func (f Flow) MatchesPINClass(class string, platform Platform) bool {
	if f.req.Platform != platform || f.step != PIN {
		return false
	}
	switch class {
	case "login":
		return f.req.Purpose == Login && f.mailOK && (platform == "PA" || platform == "TA" || platform.Desktop())
	case "qr":
		return f.req.Purpose == Link && platform.Desktop()
	}
	return false
}

func validFlowRecord(id string, f Flow) bool {
	if !flowRef.MatchString(id) || snapshotFlow(f).flow() != f {
		return false
	}
	if f.step == Cancelled {
		return f == (Flow{step: Cancelled})
	}
	r, o := f.req, f.owner
	if r.FlowID != id || !flowRef.MatchString(r.Device) || r.Until.IsZero() || !f.MatchesDevice(r.Device, r.Platform) || f.sends < 0 {
		return false
	}
	if r.Purpose != Signup && (!o.valid() || !flowRef.MatchString(o.ID) || !flowRef.MatchString(o.PhoneRef) || !flowRef.MatchString(o.MailRef)) {
		return false
	}
	if f.dest != "" && !flowRef.MatchString(f.dest) {
		return false
	}
	if r.PhoneRef != "" && !flowRef.MatchString(r.PhoneRef) || !utf8.ValidString(f.session) {
		return false
	}
	if f.sends == 0 {
		if f.otp != (challenge{}) {
			return false
		}
	} else {
		// Expiry is at most ten minutes after issuance, and retry is
		// strictly later than issuance even on an expired record.
		b := f.otp.binding
		if f.step != SMS && f.step != Mail || f.dest == "" || f.otp.left < 0 || !flowRef.MatchString(b.ChallengeID) ||
			b != (Binding{id, r.Device, f.dest, b.ChallengeID, r.Purpose, f.step}) || f.otp.expires.IsZero() ||
			f.otp.expires.After(r.Until) || f.otp.retry.IsZero() ||
			!f.otp.retry.After(f.otp.expires.Add(-10*time.Minute)) {
			return false
		}
	}
	if f.candidate != (Registration{}) {
		if f.step != Pending && f.step != Done || r.Purpose != Signup && r.Purpose != Replace ||
			!validRegistrationUsername(f.candidate.Username) || !flowRef.MatchString(f.candidate.NewID) ||
			strings.TrimSpace(f.candidate.DisplayName) == "" || f.candidate.NewID == o.ID || !utf8.ValidString(f.candidate.DisplayName) {
			return false
		}
	} else if f.step == Pending {
		return false
	}
	switch r.Purpose {
	case Phone, Email, OpenPIN, ErasePIN:
		if f.session == "" || f.grantEpoch == 0 || f.dest == "" || r.PhoneRef != "" && r.PhoneRef != o.PhoneRef {
			return false
		}
		if r.Purpose == OpenPIN || r.Purpose == ErasePIN {
			if f.dest != o.MailRef {
				return false
			}
		}
		finished := f.step == Edit || f.step == Done
		if !finished && f.sends == 0 {
			return false
		}
		if r.Purpose == Phone {
			return (f.step == SMS || finished) && f.smsOK == finished && !f.mailOK
		}
		return (f.step == Mail || finished) && f.mailOK == finished && !f.smsOK
	}
	if f.session != "" || f.grantEpoch != 0 {
		return false
	}
	switch r.Purpose {
	case Login:
		return r.PhoneRef == o.PhoneRef && f.dest == o.MailRef && !f.smsOK &&
			((f.step == Mail && !f.mailOK) || ((f.step == PIN || f.step == Done) && f.mailOK))
	case Link:
		return r.Platform.Desktop() && (r.PhoneRef == "" || r.PhoneRef == o.PhoneRef) && (f.step == PIN || f.step == Done) && !f.smsOK && !f.mailOK && f.dest == ""
	case Signup, Replace:
		if !r.Platform.Mobile() || !flowRef.MatchString(r.PhoneRef) ||
			(r.Purpose == Signup && o != (Owner{})) || (r.Purpose == Replace && r.PhoneRef != o.PhoneRef) {
			return false
		}
		switch f.step {
		case SMS:
			return !f.smsOK && !f.mailOK && f.dest == r.PhoneRef
		case Mail:
			return f.smsOK && !f.mailOK && (f.dest == "" || f.sends > 0)
		case Profile, Pending, Done:
			return f.smsOK && f.mailOK && f.dest != ""
		}
	}
	return false
}

func (v FlowVault) configured(ctx context.Context, tx *sql.Tx, id string) bool {
	return !enrollmentOTPNil(ctx) && ctx.Err() == nil && tx != nil && v.Seal != nil && v.Open != nil &&
		flowRef.MatchString(v.Environment) && flowRef.MatchString(id)
}

func (v FlowVault) ready(ctx context.Context, tx *sql.Tx, id string) bool {
	if !v.configured(ctx, tx, id) {
		return false
	}
	var ok bool
	return tx.QueryRowContext(ctx, `SELECT current_setting('transaction_isolation')='serializable'`).Scan(&ok) == nil && ok && ctx.Err() == nil
}
func (v FlowVault) scope(id string, n uint64, terminal bool) []byte {
	b, _ := json.Marshal([]any{"authority.entry_flow.v1", v.Environment, id, n, terminal})
	return b
}

func (v FlowVault) Load(ctx context.Context, tx *sql.Tx, id string) (Flow, uint64, error) {
	if !v.ready(ctx, tx, id) {
		return Flow{}, 0, Unavailable
	}
	var version uint64
	var terminal bool
	var sealed []byte
	err := tx.QueryRowContext(ctx, `SELECT version,terminal,sealed FROM authority.entry_flow
 WHERE environment=$1 AND flow_id=$2 FOR UPDATE`, v.Environment, id).Scan(&version, &terminal, &sealed)
	if ctx.Err() != nil {
		return Flow{}, 0, Unavailable
	}
	if err == sql.ErrNoRows {
		return Flow{}, 0, nil
	}
	if err != nil || version == 0 || version > maxEntryNumber || len(sealed) == 0 || len(sealed) > 131072 {
		return Flow{}, 0, Unavailable
	}
	// Allow in-place authenticated decryption, but never accept an unchanged
	// plaintext record as the result of opening the protected column.
	input := bytes.Clone(sealed)
	defer clear(input)
	raw, err := v.Open(ctx, v.scope(id, version, terminal), input)
	defer clear(raw)
	if err != nil || len(raw) == 0 || len(raw) > 65536 || bytes.Equal(raw, sealed) || ctx.Err() != nil {
		return Flow{}, 0, Unavailable
	}
	var stored flowRecord
	if json.Unmarshal(raw, &stored) != nil || stored.Format != 1 {
		return Flow{}, 0, Denied
	}
	f := stored.flow()
	check, err := json.Marshal(snapshotFlow(f))
	defer clear(check)
	if err != nil || !bytes.Equal(check, raw) || !validFlowRecord(id, f) || uint64(f.sends) > version ||
		terminal != (f.step == Done || f.step == Cancelled) || ctx.Err() != nil {
		return Flow{}, 0, Denied
	}
	return f, version, nil
}

// Match the exact state change of Issue without reserving budget twice.
// The admitted adapter verifies the actual Limits against the locked policy.
// The vault verifies the shape, and bindIssue checks these exact timestamps
// and identifiers against the reservation in the caller's transaction.
func matchesFlowIssue(at time.Time, old, next Flow) bool {
	if !old.valid(at) || at != flowUTC(at) || (old.step != SMS && old.step != Mail) ||
		old.dest == "" || at.Before(old.otp.retry) || next.sends <= old.sends || next.sends-old.sends != 1 {
		return false
	}
	x := next.otp
	id := x.binding.ChallengeID
	if !flowRef.MatchString(id) || id == old.otp.binding.ChallengeID || x.left < 1 ||
		x.expires != flowUTC(x.expires) || !at.Before(x.expires) || x.expires.After(at.Add(10*time.Minute)) ||
		x.expires.After(old.req.Until) || x.retry != flowUTC(x.retry) || !at.Before(x.retry) ||
		at.Add(x.retry.Sub(at)) != x.retry {
		return false
	}
	// Issue clips expiry at the flow deadline, never the cooldown.
	old.otp = challenge{
		binding: Binding{FlowID: old.req.FlowID, Device: old.req.Device, DestinationRef: old.dest,
			ChallengeID: id, Purpose: old.req.Purpose, Channel: old.step},
		expires: x.expires, retry: x.retry, left: x.left,
	}
	old.sends++
	return old == next
}

func initialFlow(at time.Time, f Flow) bool {
	if !f.valid(at) || f.smsOK || f.mailOK || f.candidate != (Registration{}) {
		return false
	}
	switch f.req.Purpose {
	case Signup, Replace, Login:
		start, err := Start(at, f.req, f.owner)
		if err != nil {
			return false
		}
		if f.sends == 0 {
			// CommitFlow persists Start alone.
			return f == start
		}
		// RunEnrollmentOTP may start an absent flow and issue its first
		// SMS atomically. Never treat login mail as initial enrollment.
		return (f.req.Purpose == Signup || f.req.Purpose == Replace) &&
			start.step == SMS && matchesFlowIssue(at, start, f)
	case Link:
		// Only a spent desktop QR can introduce a PIN flow without email.
		return f == (Flow{req: f.req, owner: f.owner, step: PIN})
	case Phone, Email, OpenPIN, ErasePIN:
		// The caller verifies the edit grant. validFlowRecord checks its
		// purpose, channel, session, epoch and destination before this call.
		start := Flow{req: f.req, owner: f.owner, session: f.session, grantEpoch: f.grantEpoch,
			step: f.step, dest: f.dest}
		return matchesFlowIssue(at, start, f)
	}
	return false
}

func advancesFlow(at time.Time, old, next Flow) bool {
	if old.step == Done || old.step == Cancelled {
		return false
	}
	if next.step == Cancelled {
		old.Cancel()
		return old == next
	}
	if !old.valid(at) || old.req != next.req || old.owner != next.owner || old.session != next.session || old.grantEpoch != next.grantEpoch {
		return false
	}
	switch old.step {
	case SMS, Mail:
		same := old.step == next.step
		if same && next.sends > old.sends {
			if old.dest == "" && old.BindMail(at, next.dest) != nil {
				return false
			}
			return matchesFlowIssue(at, old, next)
		}
		if old.otp.left < 1 || !at.Before(old.otp.expires) {
			return false
		}
		if same {
			old.otp.left--
			return old == next
		}
		old.otp = challenge{}
		old.sends = 0
		if old.step == SMS {
			old.smsOK = true
			if old.req.Purpose == Phone {
				old.step = Edit
			} else {
				old.step, old.dest = Mail, ""
			}
		} else {
			old.mailOK = true
			switch old.req.Purpose {
			case Login:
				old.step = PIN
			case Signup, Replace:
				old.step = Profile
			case Email, OpenPIN, ErasePIN:
				old.step = Edit
			default:
				return false
			}
		}
	case PIN:
		if old.Consume(at, old.owner, old.req.Device) != nil {
			return false
		}
	case Profile:
		if next.step == Pending {
			old.step, old.candidate = Pending, next.candidate
		} else {
			old.step = Done
		}
	case Pending, Edit:
		old.step = Done
	default:
		return false
	}
	return old == next
}

// Save cannot introduce an issued challenge. SaveIssued also authenticates
// the exact reservation against the protected pending claim. The caller must
// rollback on any failure, including receipt finalization after this CAS.
func (v FlowVault) Save(ctx context.Context, tx *sql.Tx, id string, expected uint64, next Flow) error {
	return v.save(ctx, tx, id, expected, next, nil, time.Time{})
}

func (v FlowVault) SaveIssued(ctx context.Context, tx *sql.Tx, id string, expected uint64, next Flow, grant EntryGrant, issuedAt time.Time) error {
	return v.save(ctx, tx, id, expected, next, &grant, issuedAt)
}

func (v FlowVault) save(ctx context.Context, tx *sql.Tx, id string, expected uint64, next Flow, grant *EntryGrant, issuedAt time.Time) error {
	if !v.configured(ctx, tx, id) || expected >= maxEntryNumber {
		return Unavailable
	}
	// Preserve the exact instant across location and monotonic representations.
	// Never let truncation turn a different reservation into an apparent match.
	next.req.Until = next.req.Until.UTC()
	next.otp.expires = next.otp.expires.UTC()
	next.otp.retry = next.otp.retry.UTC()
	if !validFlowRecord(id, next) {
		return Denied
	}
	terminal := next.step == Done || next.step == Cancelled
	if expected == 0 && terminal {
		return Stale
	}
	if grant != nil {
		issuedAt = issuedAt.UTC()
		firstSMS := expected == 0 && next.step == SMS && (next.req.Purpose == Signup || next.req.Purpose == Replace)
		// A resend grant cannot introduce a new edit. Its first challenge
		// belongs to the fresh PIN-authorized beginEdit transaction alone.
		firstEdit := expected == 0 && validEditIssue(next.req.Purpose, next.step)
		if grant.Environment != v.Environment || grant.Device != next.req.Device ||
			next.sends < 1 || next.otp.binding.FlowID != id || issuedAt.IsZero() || issuedAt != flowUTC(issuedAt) ||
			(grant.Action == "beginEdit") != firstEdit ||
			firstEdit && (!grant.FlowUntil.Equal(next.req.Until) || next.req.Purpose == Phone && !next.req.Platform.Mobile() && !next.req.Platform.Desktop()) ||
			(!firstEdit && grant.Action != "sendOTP" && !(grant.Action == "startAuth" && firstSMS)) {
			return Denied
		}
		if err := grant.Check(ctx, tx); err != nil {
			return err
		}
		if err := grant.lockOwner(ctx, tx, next.owner); err != nil {
			return err
		}
	}

	// Reject stale or terminal IDs before binding a fresh authorization.
	// The unique INSERT still fences a concurrent first writer.
	old, n, err := v.Load(ctx, tx, id)
	if err != nil {
		return err
	}
	if n != expected || old.step == Done || old.step == Cancelled {
		return Stale
	}
	issuing := next.sends > old.sends
	if issuing != (grant != nil) {
		return Denied
	}
	now, err := entryNow(ctx, tx)
	if err != nil {
		return err
	}
	at := now
	if issuing {
		// A wait may cross the previous cooldown. Compare the original
		// reservation time, never the later time at which Save acquired locks.
		if issuedAt.After(now) {
			return Denied
		}
		if !now.Before(next.otp.expires) {
			return Expired
		}
		at = issuedAt
	}
	if expected == 0 {
		if !initialFlow(at, next) {
			return Denied
		}
	} else if !advancesFlow(at, old, next) {
		return Denied
	}
	if issuing {
		d := Dispatch{Scope: next.otp.binding, Expires: next.otp.expires, Retry: next.otp.retry}
		if err := grant.bindIssue(ctx, tx, issuedAt, d); err != nil {
			return err
		}
	}
	record := snapshotFlow(next)
	raw, err := json.Marshal(record)
	defer clear(raw)
	if err != nil || len(raw) > 65536 {
		return Unavailable
	}
	input := bytes.Clone(raw)
	defer clear(input)
	sealed, err := v.Seal(ctx, v.scope(id, expected+1, terminal), input)
	if err != nil || len(sealed) == 0 || len(sealed) > 131072 || bytes.Equal(sealed, raw) || ctx.Err() != nil {
		return Unavailable
	}
	var result sql.Result
	if expected == 0 {
		result, err = tx.ExecContext(ctx, `INSERT INTO authority.entry_flow(environment,flow_id,version,terminal,sealed)
 VALUES ($1,$2,1,false,$3) ON CONFLICT (environment,flow_id) DO NOTHING`, v.Environment, id, sealed)
	} else {
		result, err = tx.ExecContext(ctx, `UPDATE authority.entry_flow SET version=version+1,terminal=$4,sealed=$5
 WHERE environment=$1 AND flow_id=$2 AND version=$3 AND NOT terminal`, v.Environment, id, expected, terminal, sealed)
	}
	if err != nil || enrollmentOTPNil(result) || ctx.Err() != nil {
		return Unavailable
	}
	affected, err := result.RowsAffected()
	if err != nil || ctx.Err() != nil {
		return Unavailable
	}
	if affected != 1 {
		return Stale
	}
	if next.step == Cancelled {
		// Cancellation remains possible after both deadlines.
		return nil
	}
	if issuing {
		if err := grant.Check(ctx, tx); err != nil {
			return err
		}
	}
	// A successful proof clears next.otp. Both a match and a spent attempt
	// still depend on the original challenge until the last write completes.
	end, err := entryNow(ctx, tx)
	if err != nil || ctx.Err() != nil {
		return Unavailable
	}
	if end.Before(now) || !end.Before(next.req.Until) ||
		issuing && (!end.Before(next.otp.expires) || !end.Before(grant.deadline())) ||
		!issuing && old.sends > 0 && !end.Before(old.otp.expires) {
		return Expired
	}
	return nil
}
