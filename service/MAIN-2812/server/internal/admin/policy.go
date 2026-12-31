package admin

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/control"
	"ultratel.local/chat/internal/identity"
	"ultratel.local/chat/internal/quota"
	"ultratel.local/chat/internal/retention"
)

// Trust must check the signed platform-specific catalog, editorial safety
// (including private data and secrets), and exact keyed phone search indexes.
// RedeemInvite consumes a flow-bound single-use invitation in the same transaction.
type Trust interface {
	SignedRelease(context.Context, string, string, Release) error
	SafeText(context.Context, string, Pair) error
	PhoneIndex(context.Context, string) (string, error)
	RedeemInvite(context.Context, *sql.Tx, string) error
}
type Pair struct {
	VI string `json:"vi"`
	EN string `json:"en"`
}
type Release struct {
	Latest  string `json:"latest"`
	Minimum string `json:"minimum"`
	URL     string `json:"url"`
	Notes   Pair   `json:"notes"`
}
type Modes struct {
	Registration string `json:"registration"`
	Maintenance  string `json:"maintenance"`
	Message      Pair   `json:"message"`
	Until        string `json:"until"`
}
type PublicPolicy struct {
	Revision int64  `json:"revision"`
	Platform string `json:"platform"`
	Release
	Modes
}
type Settings struct {
	Modes
	Releases   map[string]Release          `json:"releases"`
	Quota      *int64                      `json:"quota"`
	TTL        map[string]retention.Period `json:"ttl"`
	EveryHours int                         `json:"everyHours"`
	KeepDays   int                         `json:"keepDays"`
}
type config struct {
	Revision int64
	Settings
}
type reader interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func platform(p string) bool {
	return slices.Contains([]string{"IP", "AN", "PA", "TA", "MC", "WN", "WB"}, p)
}
func one(v string, options ...string) bool { return slices.Contains(options, v) }
func clean(v string) bool {
	return v != "" && strings.TrimSpace(v) == v && len(v) <= 2048 && strings.IndexFunc(v, func(x rune) bool { return unicode.IsControl(x) || unicode.Is(unicode.Cf, x) }) < 0
}
func (s Service) text(ctx context.Context, purpose string, t Pair) error {
	if !clean(t.VI) || !clean(t.EN) {
		return invalid
	}
	if s.Trust == nil || s.Trust.SafeText(ctx, purpose, t) != nil {
		return denied
	}
	return nil
}

var semver = regexp.MustCompile(`^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$`)

func version(v string) []int {
	var out []int
	for _, p := range strings.Split(v, ".") {
		n, _ := strconv.Atoi(p)
		out = append(out, n)
	}
	return out
}
func (s Service) release(ctx context.Context, p string, r Release) error {
	u, e := url.Parse(r.URL)
	if !platform(p) || !r.ValidVersions() || e != nil || !clean(r.URL) || !utf8.ValidString(r.URL) || !strings.HasPrefix(r.URL, "https://") || strings.ContainsAny(r.URL, `?#\`) || u.Scheme != "https" || u.Hostname() == "" || u.Host != u.Hostname() || u.Host != strings.ToLower(u.Host) || u.User != nil || u.Fragment != "" || u.RawQuery != "" || strings.EqualFold("https://"+u.Host, s.Origin) {
		return invalid
	}
	path := u.EscapedPath()
	if r.URL != "https://"+u.Host+path || strings.Contains(path, "//") {
		return invalid
	}
	for _, part := range strings.Split(path, "/") {
		segment, err := url.PathUnescape(part)
		if err != nil || !utf8.ValidString(segment) || segment == "." || segment == ".." || strings.ContainsAny(segment, `/\?#`) || strings.IndexFunc(segment, func(x rune) bool { return unicode.IsControl(x) || unicode.Is(unicode.Cf, x) }) >= 0 {
			return invalid
		}
	}
	if e = s.text(ctx, "release", r.Notes); e != nil {
		return e
	}
	if s.Trust.SignedRelease(ctx, s.Environment, p, r) != nil {
		return denied
	}
	return nil
}
func validModes(m Modes) bool {
	if !one(m.Registration, "public", "approval", "invitation", "closed") {
		return false
	}
	if m.Maintenance == "none" {
		return m.Until == "" && m.Message == (Pair{})
	}
	_, e := time.Parse(time.RFC3339, m.Until)
	return e == nil && one(m.Maintenance, "all", "registration", "login") && clean(m.Message.VI) && clean(m.Message.EN)
}
func (s Service) load(ctx context.Context, db reader, write bool) (config, error) {
	var v config
	var raw []byte
	if s.DB == nil || db == nil || !token.MatchString(s.Environment) {
		return v, missing
	}
	stmt := `SELECT revision,settings FROM d1.control WHERE singleton AND environment=$1`
	if write {
		stmt += ` FOR UPDATE`
	}
	if db.QueryRowContext(ctx, stmt, s.Environment).Scan(&v.Revision, &raw) != nil || json.Unmarshal(raw, &v.Settings) != nil || v.Revision < 1 || v.Revision > maxSafe || !validModes(v.Modes) || v.Releases == nil || v.Quota == nil || *v.Quota < 0 || *v.Quota > maxSafe || len(v.TTL) != 6 || v.EveryHours < 1 || v.EveryHours > 8760 || v.KeepDays < 1 || v.KeepDays > 36500 {
		return config{}, missing
	}
	for p := range v.Releases {
		if !platform(p) {
			return config{}, missing
		}
	}
	for _, kind := range []string{"message", "image", "video", "file", "voice", "call"} {
		period, ok := v.TTL[kind]
		if !ok {
			return config{}, missing
		}
		if _, e := period.End(time.Now()); e != nil {
			return config{}, missing
		}
	}
	return v, nil
}
func (s Service) public(ctx context.Context, v config, p string) (PublicPolicy, error) {
	r, ok := v.Releases[p]
	if !ok || !clientModes(v.Modes) || s.release(ctx, p, r) != nil || v.Maintenance != "none" && s.text(ctx, "maintenance", v.Message) != nil {
		return PublicPolicy{}, missing
	}
	out := PublicPolicy{v.Revision, p, r, v.Modes}
	encoded, err := json.Marshal(out)
	if err != nil || len(encoded) > 32768 {
		return PublicPolicy{}, missing
	}
	return out, nil
}

// Lock order for H1/A1/G1/F2/H4: singleton, account, group. A3 must stamp the
// current epoch into new sessions, including QR; unlocking cannot revive old ones.
func (s Service) Authorize(ctx context.Context, tx *sql.Tx, kind string, k c.Key, epoch int64, group string) error {
	if tx == nil || !k.Valid() || epoch <= 0 || !one(kind, "login", "activity") {
		return denied
	}
	v, e := s.load(ctx, tx, true)
	if e != nil {
		return e
	}
	if v.Maintenance == "all" || v.Maintenance == kind {
		return denied
	}
	var ok bool
	if tx.QueryRowContext(ctx, `SELECT status='active' AND generation=$2 AND epoch=$3 FROM d1.accounts WHERE id=$1 FOR SHARE`, k.ID, k.Generation, epoch).Scan(&ok) != nil || !ok {
		return denied
	}
	if group != "" && (tx.QueryRowContext(ctx, `SELECT status='active' FROM d1.groups WHERE id=$1 FOR SHARE`, group).Scan(&ok) != nil || !ok) {
		return denied
	}
	return nil
}

// Register is only called with the server-locked flow. Caller must rollback any
// error, commit plan and A3 metadata together, and keep revocation outside maintenance.
func (s Service) Register(ctx context.Context, tx *sql.Tx, flow string, snap control.Snapshot, in control.Enroll, auth identity.EnrollmentAuthority) (control.RegistrationPlan, error) {
	none := control.RegistrationPlan{}
	if tx == nil || !token.MatchString(flow) || !snap.Flow.MatchesRegistration(flow) || !clean(in.Profile.DisplayName) || !clean(in.Profile.Username) {
		return none, denied
	}
	v, e := s.load(ctx, tx, true)
	if e != nil {
		return none, e
	}
	if one(v.Maintenance, "registration", "all") || v.Registration == "closed" {
		return none, denied
	}
	in.Policy = identity.Policy{Mode: v.Registration}
	switch v.Registration {
	case "approval":
		var status, label string
		e = tx.QueryRowContext(ctx, `SELECT status,label FROM d1.applications WHERE id=$1 FOR UPDATE`, flow).Scan(&status, &label)
		// A fresh flow must not attach to an existing decision. A resumed one
		// cannot recreate a missing row or change what the owner reviewed.
		if snap.Flow.Step() == identity.Pending {
			if e != nil || !one(status, "pending", "approved") || label != in.Profile.DisplayName {
				return none, denied
			}
			in.Policy.Approved = status == "approved"
		} else if e != sql.ErrNoRows {
			return none, conflict
		}
	case "invitation":
		if s.Trust == nil || s.Trust.RedeemInvite(ctx, tx, flow) != nil {
			return none, denied
		}
		in.Policy.InvitationValid = true
	}
	plan, e := control.Register(snap, in, time.Now().UTC(), auth)
	if e != nil {
		return none, e
	}
	if plan.Pending {
		if v.Registration != "approval" || !plan.Flow.MatchesRegistration(flow) {
			return none, denied
		}
		if snap.Flow.Step() != identity.Pending {
			if changed(tx.ExecContext(ctx, `INSERT INTO d1.applications(id,version,label,created,status) VALUES($1,1,$2,clock_timestamp(),'pending')`, flow, in.Profile.DisplayName)) != nil {
				return none, conflict
			}
		}
		var matches bool
		if tx.QueryRowContext(ctx, `SELECT status='pending' AND label=$2 FROM d1.applications WHERE id=$1 FOR UPDATE`, flow, in.Profile.DisplayName).Scan(&matches) != nil || !matches {
			return none, conflict
		}
		return plan, nil
	}
	if plan.Intent.FlowID != flow {
		return none, denied
	}
	if in.Policy.Approved {
		if changed(tx.ExecContext(ctx, `UPDATE d1.applications SET status='consumed',version=version+1 WHERE id=$1 AND status='approved'`, flow)) != nil {
			return none, conflict
		}
	}
	return plan, nil
}

// Re-read under the same transaction immediately before reserving/settling.
func (s Service) Quota(ctx context.Context, tx *sql.Tx, k c.Key) (quota.Policy, error) {
	if tx == nil || !k.Valid() {
		return quota.Policy{}, denied
	}
	v, e := s.load(ctx, tx, true)
	if e != nil {
		return quota.Policy{}, e
	}
	var n sql.NullInt64
	if tx.QueryRowContext(ctx, `SELECT quota_bytes FROM d1.accounts WHERE id=$1 AND generation=$2 AND status='active' FOR SHARE`, k.ID, k.Generation).Scan(&n) != nil {
		return quota.Policy{}, denied
	}
	p := quota.Policy{Revision: uint64(v.Revision), Default: *v.Quota, TTL: v.TTL, Override: map[c.Key]int64{}}
	if n.Valid {
		p.Override[k] = n.Int64
	}
	return p, nil
}
