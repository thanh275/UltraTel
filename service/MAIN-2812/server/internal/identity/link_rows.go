package identity

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"
)

// SQLLinkRows is created by the signed desktop or phone admission. The
// revalidator locks both the issuing desktop installation and caller session,
// confirms the exact scanned binding and checks the one-use claim evidence.
// Phone resolves the ORIGINAL approving session under these same locks.
type SQLLinkRows struct {
	Grant                                               EntryGrant
	Vault                                               FlowVault
	Action                                              LinkAction
	Request                                             Request
	Binding, TargetSession, CallerSession, CallerDevice string
	CallerPlatform                                      Platform
	Decision                                            string
	Owner                                               Owner
	Phone                                               func(context.Context, *sql.Tx, string, string, string, string) (Owner, Platform, error)
	used                                                atomic.Bool
	turn                                                atomic.Pointer[linkTurn]
}

var _ LinkRows = (*SQLLinkRows)(nil)

type linkRecord struct {
	Request                          Request
	Binding, TargetSession, Approver string
	Owner                            Owner
	Decided, Used                    bool
}

func linkSnapshot(s LinkState) linkRecord {
	q := s.QR
	return linkRecord{q.req, q.binding, s.TargetSession, q.approver, q.grant, q.decided, q.used}
}
func (r linkRecord) state() LinkState {
	return LinkState{QR: QR{req: r.Request, binding: r.Binding, grant: r.Owner, approver: r.Approver, decided: r.Decided, used: r.Used}, TargetSession: r.TargetSession}
}

type linkTurn struct {
	tx       *sql.Tx
	grant    EntryGrant
	vault    FlowVault
	locked   LockedLink
	previous LinkState
	version  int
	phone    *lockedPhone
	start    entrySample
}

type lockedPhone struct {
	session, challenge, target, binding string
	owner                               Owner
	platform                            Platform
	called                              bool
}

func (p *lockedPhone) VerifyPhone(session, challenge, target, binding string) (Owner, Platform, error) {
	if p == nil || p.called || p.session != session || p.challenge != challenge || p.target != target || p.binding != binding {
		return Owner{}, "", Denied
	}
	p.called = true
	return p.owner, p.platform, nil
}

func (t *linkTurn) aad(n int, state, claim string) []byte {
	a, _ := json.Marshal([]any{"authority.link_request.v1", t.grant.Environment, t.locked.Challenge, n, state, claim})
	return a
}

func (t *linkTurn) load(ctx context.Context) error {
	x := &t.locked
	g := t.grant
	var status, claim, action, device string
	var sealed, reply []byte
	var until time.Time
	// A prior command need not still be live, but it must have committed
	// exactly the transition represented by this sealed QR version.
	const q = `SELECT l.version,l.state,l.claim_id,l.sealed,l.until_at,a.action,a.device,a.reply
 FROM authority.link_request l JOIN authority.entry_claim a
 ON a.environment=l.environment AND a.claim_id=l.claim_id
 WHERE l.environment=$1 AND l.flow_id=$2 AND l.until_at>clock_timestamp()
 AND a.finalized_at IS NOT NULL AND a.finalized_at<=clock_timestamp()
 AND a.finalized_at<a.until_at AND a.until_at<=l.until_at AND NOT a.denied
 AND a.issue_ref IS NULL AND a.admitted_tx<>pg_current_xact_id()
 FOR UPDATE OF l FOR SHARE OF a`
	err := t.tx.QueryRowContext(ctx, q, g.Environment, x.Challenge).Scan(&t.version, &status, &claim, &sealed, &until, &action, &device, &reply)
	if errors.Is(err, sql.ErrNoRows) && ctx.Err() == nil {
		if x.Action == LinkCreate {
			return nil
		}
		return Stale
	}
	if err != nil || ctx.Err() != nil {
		return Unavailable
	}
	if !until.Equal(x.Request.Until) || !entryRef.MatchString(claim) || len(sealed) == 0 || len(sealed) > 131072 {
		return Stale
	}
	var previous map[string]any
	switch x.Action {
	case LinkDecide:
		if t.version != 1 || status != "created" || action != "createQR" || device != x.Request.Device {
			return Stale
		}
		previous = map[string]any{"challenge_id": x.Challenge, "expires_at": until.UnixMilli()}
	case LinkClaim:
		if t.version != 2 || status != "approved" || action != "approveQR" || device == x.Request.Device {
			return Stale
		}
		previous = map[string]any{"state": "approved"}
	default:
		return Stale
	}
	expected, err := json.Marshal(previous)
	if err != nil || !bytes.Equal(reply, expected) {
		return Denied
	}
	input := bytes.Clone(sealed)
	defer clear(input)
	raw, err := t.vault.Open(ctx, t.aad(t.version, status, claim), input)
	defer clear(raw)
	if err != nil || len(raw) == 0 || len(raw) > 65536 || bytes.Equal(raw, sealed) || ctx.Err() != nil {
		return Unavailable
	}
	var r linkRecord
	if json.Unmarshal(raw, &r) != nil {
		return Denied
	}
	canonical, err := json.Marshal(r)
	defer clear(canonical)
	if err != nil || !bytes.Equal(canonical, raw) || r.Used || r.TargetSession != x.TargetSession || r.Request != x.Request || r.Binding != x.Binding {
		return Denied
	}
	if x.Action == LinkDecide && (r.Decided || r.Approver != "" || r.Owner != (Owner{})) ||
		x.Action == LinkClaim && (!r.Decided || r.Approver == "" || r.Approver == r.TargetSession || r.Owner != x.Owner) {
		return Denied
	}
	t.previous = r.state()
	current := t.previous
	x.Current = &current
	return nil
}

func (r *SQLLinkRows) LockLink(ctx context.Context, tx *sql.Tx, key string) (LockedLink, error) {
	var zero LockedLink
	if r == nil || !r.used.CompareAndSwap(false, true) {
		return zero, Unavailable
	}
	g, req, v, phone := r.Grant, r.Request, r.Vault, r.Phone
	req.Until = req.Until.UTC()
	x := LockedLink{Action: r.Action, Request: req, Challenge: req.FlowID, Binding: r.Binding,
		TargetSession: r.TargetSession, CallerSession: r.CallerSession, CallerDevice: r.CallerDevice,
		CallerPlatform: r.CallerPlatform, Approve: r.Decision == "approve", Owner: r.Owner}
	if !v.configured(ctx, tx, req.FlowID) || g.Device != x.CallerDevice || g.Environment != v.Environment ||
		!entryRef.MatchString(req.Device) || req.Until != flowUTC(req.Until) || !req.Until.Equal(g.FlowUntil) ||
		req.Purpose != Link || !req.Platform.Desktop() || req.PhoneRef != "" || strings.TrimSpace(x.Binding) == "" ||
		!utf8.ValidString(x.Binding) || utf8.RuneCountInString(x.Binding) > 256 || strings.IndexFunc(x.Binding, unicode.IsControl) >= 0 ||
		x.CallerSession == "" || x.TargetSession == "" || !utf8.ValidString(x.CallerSession) || !utf8.ValidString(x.TargetSession) {
		return zero, Denied
	}
	if x.Action != LinkCreate && (phone == nil || !x.Owner.valid() || !entryRef.MatchString(x.Owner.PhoneRef) || !entryRef.MatchString(x.Owner.MailRef)) {
		return zero, Denied
	}
	action := ""
	switch x.Action {
	case LinkCreate, LinkClaim:
		if r.Decision != "" || x.CallerSession != x.TargetSession || x.CallerDevice != req.Device || x.CallerPlatform != req.Platform {
			return zero, Denied
		}
		if x.Action == LinkCreate {
			if x.Owner != (Owner{}) || phone != nil {
				return zero, Denied
			}
			action = "createQR"
		} else {
			action = "claimQR"
		}
	case LinkDecide:
		if !x.Approve && r.Decision != "reject" || x.CallerSession == x.TargetSession || x.CallerDevice == req.Device ||
			x.CallerPlatform != "IP" && x.CallerPlatform != "AN" {
			return zero, Denied
		}
		action = "approveQR"
	default:
		return zero, Denied
	}
	start, err := sampleEntry(ctx, tx)
	if err != nil {
		return zero, err
	}
	if _, err := g.Claim(ctx, tx, key, action); err != nil {
		return zero, err
	}
	if err := g.lockOwner(ctx, tx, x.Owner); err != nil {
		return zero, err
	}
	if _, n, err := v.Load(ctx, tx, req.FlowID); err != nil {
		return zero, err
	} else if n != 0 {
		return zero, Stale
	}
	t := &linkTurn{tx: tx, grant: g, vault: v, locked: x, start: start}
	if err := t.load(ctx); err != nil {
		return zero, err
	}
	if x.Action != LinkCreate {
		session := x.CallerSession
		if x.Action == LinkClaim {
			session = t.previous.QR.approver
		}
		o, p, err := phone(ctx, tx, session, req.FlowID, req.Device, x.Binding)
		if err != nil || o != x.Owner || p != "IP" && p != "AN" || x.Action == LinkDecide && p != x.CallerPlatform {
			return zero, Denied
		}
		t.phone = &lockedPhone{session, req.FlowID, req.Device, x.Binding, o, p, false}
		t.locked.Phones = t.phone
	}
	at, err := g.authorized(ctx, tx, g.deadline())
	if err != nil {
		return zero, err
	}
	if at.db.Before(start.db) || !start.before(g.deadline()) {
		return zero, Expired
	}
	t.locked.At = at.db
	r.turn.Store(t)
	out := t.locked
	if out.Current != nil {
		copy := *out.Current
		out.Current = &copy
	}
	return out, nil
}

// Invoked even when applying the locked transition fails or the caller
// cancels before Save. A competing invocation cannot remove our turn.
func (r *SQLLinkRows) discardLink(tx *sql.Tx) {
	if r != nil && tx != nil {
		if owned := r.turn.Load(); owned != nil && owned.tx == tx {
			r.turn.CompareAndSwap(owned, nil)
		}
	}
}
func (r *SQLLinkRows) SaveLink(ctx context.Context, tx *sql.Tx, key string, next LinkState, flow *Flow) (int64, error) {
	if r == nil {
		return 0, Unavailable
	}
	t := r.turn.Load()
	if t == nil || tx != t.tx || key != t.grant.Operation || !r.turn.CompareAndSwap(t, nil) {
		return 0, Unavailable
	}
	x, g := t.locked, t.grant

	if err := g.Check(ctx, tx); err != nil {
		return 0, err
	}
	if !t.start.before(g.deadline()) {
		return 0, Expired
	}
	if t.phone != nil {
		if !t.phone.called {
			return 0, Denied
		}
		// Re-evaluate the pure transition on the pinned result. Never consume
		// a protected proof or call the independent phone service twice.
		copy := *t.phone
		copy.called = false
		x.Phones = &copy
	}
	expected, pin, err := applyLink(x)
	if err != nil || expected != next || (pin == nil) != (flow == nil) || pin != nil && *pin != *flow {
		return 0, Stale
	}
	var status string
	var fields map[string]any
	switch x.Action {
	case LinkCreate:
		status = "created"
		fields = map[string]any{"challenge_id": x.Challenge, "expires_at": x.Request.Until.UnixMilli()}
	case LinkDecide:
		status = "rejected"
		if x.Approve {
			status = "approved"
		}
		fields = map[string]any{"state": status}
	case LinkClaim:
		status = "claimed"
		fields = map[string]any{"flow_id": x.Challenge, "next": string(PIN)}
	default:
		return 0, Denied
	}
	raw, err := json.Marshal(linkSnapshot(next))
	defer clear(raw)
	if err != nil || len(raw) > 65536 {
		return 0, Unavailable
	}
	input := bytes.Clone(raw)
	defer clear(input)
	sealed, err := t.vault.Seal(ctx, t.aad(t.version+1, status, g.ClaimID), input)
	if err != nil || len(sealed) == 0 || len(sealed) > 131072 || bytes.Equal(raw, sealed) || ctx.Err() != nil {
		return 0, Unavailable
	}
	ready, err := g.authorized(ctx, tx, g.deadline())
	if err != nil {
		return 0, err
	}
	if ready.db.Before(x.At) || !t.start.before(g.deadline()) {
		return 0, Expired
	}
	var result sql.Result
	if t.version == 0 {
		result, err = tx.ExecContext(ctx, `INSERT INTO authority.link_request(environment,flow_id,version,state,until_at,sealed,claim_id)
 SELECT $1,$2,1,$3,$4,$5,$6 WHERE $4::timestamptz>clock_timestamp() ON CONFLICT DO NOTHING`, g.Environment, x.Challenge, status, x.Request.Until, sealed, g.ClaimID)
	} else {
		result, err = tx.ExecContext(ctx, `UPDATE authority.link_request SET version=version+1,state=$3,sealed=$5,claim_id=$6
 WHERE environment=$1 AND flow_id=$2 AND until_at=$4 AND version=$7 AND state IN ('created','approved') AND until_at>clock_timestamp()`,
			g.Environment, x.Challenge, status, x.Request.Until, sealed, g.ClaimID, t.version)
	}
	if err != nil || enrollmentOTPNil(result) || ctx.Err() != nil {
		return 0, Unavailable
	}
	if n, err := result.RowsAffected(); err != nil || ctx.Err() != nil {
		return 0, Unavailable
	} else if n != 1 {
		return 0, Stale
	}
	if pin != nil {
		if err := t.vault.Save(ctx, tx, x.Challenge, 0, *pin); err != nil {
			return 0, err
		}
	}
	n, err := g.Finish(ctx, tx, fields, false)
	if err != nil {
		return 0, err
	}
	if n != 1 {
		return 0, Stale
	}
	at, err := entryNow(ctx, tx)
	if err != nil {
		return 0, err
	}
	if at.Before(ready.db) || !at.Before(g.deadline()) || !t.start.before(g.deadline()) || !ready.before(g.deadline()) {
		return 0, Expired
	}
	return n, nil
}
