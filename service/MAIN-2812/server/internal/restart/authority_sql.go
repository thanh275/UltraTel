package restart

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"errors"
	"regexp"

	a "ultratel.local/chat/internal/access"
	c "ultratel.local/chat/internal/chatcore"
	d "ultratel.local/chat/internal/devices"
	i "ultratel.local/chat/internal/identity"
)

// SQLAuthority is an independently authenticated, immutable recovery lease.
// Current fences the exact installation, binding, authority and live head
// through release. Verify must authenticate the signed original command and
// its erase authority even after retirement. Order supplies two independent
// observations, never a timestamp inference or a role from the request.
type SQLAuthority struct {
	Primary, ReadOnly    *sql.DB
	Environment, ClaimID string
	Pin                  RecoveryPin
	Registry             d.RegistryVault
	Seal, Open           func(context.Context, []byte, []byte) ([]byte, error)
	Current              func(context.Context, RecoveryPin) bool
	Verify               func(context.Context, *sql.Tx, RecoveryPin) error
	Order                func(context.Context, *sql.Tx, RecoveryPin, a.Scope) (remote, erase string, err error)
	PermitDispatch       func(context.Context, *sql.Tx, RecoveryPin) error
}

var authorityRef = regexp.MustCompile(`^[A-Za-z0-9_-]{1,96}$`)
var receiptRef = regexp.MustCompile(`^[0-9a-f]{48}$`)

func one(ctx context.Context, tx *sql.Tx, q string, args ...any) error {
	result, err := tx.ExecContext(ctx, q, args...)
	if err != nil || ctx.Err() != nil {
		return c.Unavailable
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		return c.Stale
	}
	return nil
}

func (s SQLAuthority) live(ctx context.Context, p RecoveryPin) bool {
	if ctx == nil || ctx.Err() != nil || s.Current == nil || s.Verify == nil || s.Open == nil || p != s.Pin || !p.Original.Scope.Valid() ||
		p.Original.Operation == "" || p.Issued == "" || p.Binding == "" || p.Installation == "" || p.Authority == "" ||
		!authorityRef.MatchString(s.Environment) || s.Registry.Environment != s.Environment || !authorityRef.MatchString(s.ClaimID) || s.ClaimID == p.Original.Operation {
		return false
	}
	_, bounded := ctx.Deadline()
	return bounded && s.Current(ctx, p) && ctx.Err() == nil
}
func (s SQLAuthority) valid(ctx context.Context, tx *sql.Tx, p RecoveryPin) error {
	if tx == nil || !s.live(ctx, p) {
		return c.Denied
	}
	var ok bool
	if tx.QueryRowContext(ctx, `SELECT current_setting('transaction_isolation')='serializable' AND NOT pg_is_in_recovery()`).Scan(&ok) != nil || !ok {
		return c.Unavailable
	}
	if s.Verify(ctx, tx, p) != nil || !s.live(ctx, p) {
		return c.Denied
	}
	return nil
}
func (s SQLAuthority) aad(domain string) []byte {
	b, _ := json.Marshal([]string{"authority.restart.v1", domain, s.Environment, s.ClaimID})
	return b
}
func (s SQLAuthority) protect(ctx context.Context, domain string, v any) ([]byte, error) {
	if s.Seal == nil || ctx.Err() != nil {
		return nil, c.Unavailable
	}
	plain, err := json.Marshal(v)
	defer clear(plain)
	if err != nil || len(plain) > 65536 {
		return nil, c.Unavailable
	}
	sealed, err := s.Seal(ctx, s.aad(domain), plain)
	if err != nil || len(sealed) == 0 || len(sealed) > 131072 || bytes.Equal(plain, sealed) || ctx.Err() != nil {
		return nil, c.Unavailable
	}
	return sealed, nil
}
func (s SQLAuthority) decode(ctx context.Context, domain string, sealed []byte, out any) error {
	if s.Open == nil || len(sealed) == 0 || len(sealed) > 131072 {
		return c.Unavailable
	}
	raw, err := s.Open(ctx, s.aad(domain), sealed)
	defer clear(raw)
	if err != nil || len(raw) > 65536 || json.Unmarshal(raw, out) != nil || ctx.Err() != nil {
		return c.Unavailable
	}
	canonical, err := json.Marshal(out)
	defer clear(canonical)
	if err != nil || !bytes.Equal(raw, canonical) {
		return c.Denied
	}
	return nil
}

type restartOrigin struct {
	BoundSession                    string
	Original                        a.Request
	Installation, Issued, Authority string
}
type restartResult struct {
	Record    RecoveryRecord
	Reference string
}

// Record is called by the protected PIN writer before the entry claim
// is finalized. No other path can create an erase intent.
func (s SQLAuthority) Record(ctx context.Context, tx *sql.Tx, g i.EntryGrant, req a.Request) error {
	p := s.Pin
	if req != p.Original || g.Environment != s.Environment || g.ClaimID != s.ClaimID || g.Device != req.Scope.Device || g.Installation != p.Installation ||
		g.Operation != req.Operation || g.Action != "unlock" || g.Check(ctx, tx) != nil || s.valid(ctx, tx, p) != nil {
		return c.Denied
	}
	reg, _, err := s.Registry.Load(ctx, tx, req.Scope)
	if err != nil || reg.Scope(req.Scope.Device) != req.Scope || !reg.EraseSet || reg.Machines[req.Scope.Device].ID != req.Scope.Device {
		return c.Denied
	}
	sealed, err := s.protect(ctx, "origin", restartOrigin{reg.Machines[req.Scope.Device].Session, req, p.Installation, p.Issued, p.Authority})
	if err != nil {
		return err
	}
	const insert = `INSERT INTO authority.restart_intent(environment,claim_id,sealed)
 SELECT c.environment,c.claim_id,$3 FROM authority.entry_claim c JOIN authority.spent_pin u USING(environment,claim_id)
 WHERE c.environment=$1 AND c.claim_id=$2 AND c.action='unlock' AND c.device=$4 AND c.installation=$5 AND c.binding=$6
 AND c.finalized_at IS NULL AND c.until_at>clock_timestamp() AND u.consumed_at<=clock_timestamp()`
	return one(ctx, tx, insert, s.Environment, s.ClaimID, sealed, g.Device, g.Installation, g.Binding)
}

func (s SQLAuthority) origin(ctx context.Context, tx *sql.Tx, p RecoveryPin, lock bool) (string, error) {
	if err := s.valid(ctx, tx, p); err != nil {
		return "", err
	}
	// Recovery checks the historical issuance, not the expired unlock lease.
	q := `SELECT h.sealed,h.phase FROM authority.restart_intent h JOIN authority.entry_claim a USING(environment,claim_id)
 JOIN authority.pin_event e USING(environment,claim_id)
 WHERE h.environment=$1 AND h.claim_id=$2 AND a.device=$3 AND a.installation=$4 AND a.action='unlock'
 AND a.finalized_at IS NOT NULL AND NOT a.denied AND a.finalized_at<=clock_timestamp()`
	if lock {
		q += " FOR UPDATE OF h"
	}
	var sealed []byte
	var phase string
	if tx.QueryRowContext(ctx, q, s.Environment, s.ClaimID, p.Original.Scope.Device, p.Installation).Scan(&sealed, &phase) != nil {
		return "", c.Denied
	}
	var origin restartOrigin
	if err := s.decode(ctx, "origin", sealed, &origin); err != nil {
		return "", err
	}
	if origin.Original != p.Original || origin.Installation != p.Installation || origin.Issued != p.Issued || origin.Authority != p.Authority || !s.live(ctx, p) {
		return "", c.Denied
	}
	return phase, nil
}

func (s SQLAuthority) lookup(ctx context.Context, tx *sql.Tx, p RecoveryPin) (restartResult, error) {
	var zero restartResult
	if !s.live(ctx, p) {
		return zero, c.Denied
	}
	var sealed []byte
	var state, ref string
	err := tx.QueryRowContext(ctx, `SELECT state,COALESCE(receipt_ref,''),sealed FROM authority.restart_terminal
 WHERE environment=$1 AND claim_id=$2`, s.Environment, s.ClaimID).Scan(&state, &ref, &sealed)
	if errors.Is(err, sql.ErrNoRows) && ctx.Err() == nil {
		return restartResult{Record: RecoveryRecord{Original: p.Original, State: "absent"}}, nil
	}
	if err != nil {
		return zero, c.Unavailable
	}
	var result restartResult
	if err = s.decode(ctx, "result", sealed, &result); err != nil {
		return zero, err
	}
	r := result.Record
	if r.Original != p.Original || r.State != state || result.Reference != ref {
		return zero, c.Stale
	}
	switch state {
	case "committed":
		if !validOrderedResult(p.Original, orderedResult{orderedCommitted, p.Original, r.Receipt}) || !receiptRef.MatchString(ref) {
			return zero, c.Stale
		}
	case "stopped":
		if r.Receipt != (a.Receipt{}) || ref != "" {
			return zero, c.Stale
		}
	default:
		return zero, c.Stale
	}
	return result, nil
}

func (s SQLAuthority) evidence(ctx context.Context, tx *sql.Tx, p RecoveryPin, read bool) (OrderEvidence, uint64, error) {
	var zero OrderEvidence
	if s.Order == nil || !s.live(ctx, p) {
		return zero, 0, c.Unavailable
	}
	scope := p.Original.Scope
	var current uint64
	if tx.QueryRowContext(ctx, `SELECT pin_epoch FROM authority.principal WHERE environment=$1 AND account_id=$2 AND generation=$3`,
		s.Environment, scope.Account, scope.Generation).Scan(&current) != nil || current < scope.PinEpoch {
		return zero, 0, c.Stale
	}
	scope.PinEpoch = current
	var reg d.Registry
	var version uint64
	var err error
	if read {
		reg, err = s.Registry.InspectRestart(ctx, tx, scope)
	} else {
		reg, version, err = s.Registry.Load(ctx, tx, scope)
	}
	if err != nil || reg.Scope(scope.Device) != scope || reg.Machines[scope.Device].ID != scope.Device {
		return zero, 0, c.Stale
	}
	remote, erase, err := s.Order(ctx, tx, p, scope)
	if err != nil || !s.live(ctx, p) {
		return zero, 0, c.Unavailable
	}
	ev := OrderEvidence{Original: p.Original, Current: scope, Remote: remote, Erase: erase, State: Locked{Registry: reg}}
	if _, err = ev.snapshot(p.Original); err != nil {
		return zero, 0, err
	}
	return ev, version, nil
}

// Recovery and Fresh expose disjoint capabilities on the read-only primary
// pool. In particular a recovery call has no order, issuance or mutation port.
func (s SQLAuthority) Recovery() (RecoveryLookup, error) {
	if s.ReadOnly == nil || s.ReadOnly == s.Primary || s.Current == nil || s.Verify == nil {
		return RecoveryLookup{}, c.Unavailable
	}
	return RecoveryLookup{Pin: s.Pin, Current: s.live, DB: s.ReadOnly,
		Verify: func(ctx context.Context, tx *sql.Tx, p RecoveryPin) error {
			_, err := s.origin(ctx, tx, p, false)
			return err
		},
		Lookup: func(ctx context.Context, tx *sql.Tx, p RecoveryPin) (RecoveryRecord, error) {
			if _, err := s.origin(ctx, tx, p, false); err != nil {
				return RecoveryRecord{}, err
			}
			r, err := s.lookup(ctx, tx, p)
			return r.Record, err
		}}, nil
}
func (s SQLAuthority) Fresh() (FreshLookup, error) {
	q, err := s.Recovery()
	if err != nil || s.Order == nil {
		return FreshLookup{}, c.Unavailable
	}
	verify := func(ctx context.Context, tx *sql.Tx, p RecoveryPin) error {
		phase, err := s.origin(ctx, tx, p, false)
		if err != nil || phase != "fresh" {
			return c.Denied
		}
		return nil
	}
	q.Verify = verify
	return FreshLookup{Read: q, Evidence: func(ctx context.Context, tx *sql.Tx, p RecoveryPin) (OrderEvidence, error) {
		if err := verify(ctx, tx, p); err != nil {
			return OrderEvidence{}, err
		}
		e, _, err := s.evidence(ctx, tx, p, true)
		return e, err
	}}, nil
}

// DispatchReference is called only inside the original dispatch lease
// after the local commit, never by recovery. Reacquire its original locks
// on the authority primary and compare the complete terminal record.
func (s SQLAuthority) DispatchReference(ctx context.Context, r RecoveryRecord) (string, error) {
	if s.Primary == nil || s.Primary == s.ReadOnly || r.State != "committed" || r.Original != s.Pin.Original || !s.live(ctx, s.Pin) {
		return "", c.Denied
	}
	tx, err := s.Primary.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return "", c.Unavailable
	}
	defer tx.Rollback()
	phase, err := s.origin(ctx, tx, s.Pin, true)
	if err != nil || phase != "consumed" {
		return "", c.Denied
	}
	// Only dispatch is pinned to this connection's original binding.
	// Recovery may be independently authorized on a later connection.
	var sealed []byte
	const dispatched = `SELECT h.dispatch_binding FROM authority.restart_intent h
 JOIN authority.restart_fence f USING(environment,claim_id)
 JOIN authority.restart_terminal t USING(environment,claim_id)
 WHERE h.environment=$1 AND h.claim_id=$2 AND h.phase='consumed' AND h.consumed_digest IS NOT NULL
 AND f.account_id=$3 AND f.generation=$4 AND f.cutover=$5 AND t.state='committed' AND t.receipt_ref IS NOT NULL
 FOR UPDATE OF h`
	var bound RecoveryPin
	if tx.QueryRowContext(ctx, dispatched, s.Environment, s.ClaimID, r.Original.Scope.Account, r.Original.Scope.Generation, r.Receipt.CutoverSeq).Scan(&sealed) != nil ||
		s.decode(ctx, "dispatch", sealed, &bound) != nil || bound != s.Pin {
		return "", c.Denied
	}
	got, err := s.lookup(ctx, tx, s.Pin)
	if err != nil || got.Record != r || !receiptRef.MatchString(got.Reference) || s.valid(ctx, tx, s.Pin) != nil || tx.Commit() != nil || !s.live(ctx, s.Pin) {
		return "", c.Unavailable
	}
	return got.Reference, nil
}

func (s SQLAuthority) ReceiptReference(ctx context.Context, r RecoveryRecord) (string, error) {
	if s.ReadOnly == nil || s.ReadOnly == s.Primary || r.State != "committed" || r.Original != s.Pin.Original || !s.live(ctx, s.Pin) {
		return "", c.Denied
	}
	tx, err := s.ReadOnly.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable, ReadOnly: true})
	if err != nil {
		return "", c.Unavailable
	}
	defer tx.Rollback()
	phase, err := s.origin(ctx, tx, s.Pin, false)
	if err != nil || phase != "consumed" {
		return "", c.Denied
	}
	got, err := s.lookup(ctx, tx, s.Pin)
	if err != nil || got.Record != r || !receiptRef.MatchString(got.Reference) || s.valid(ctx, tx, s.Pin) != nil || !s.live(ctx, s.Pin) || tx.Commit() != nil || !s.live(ctx, s.Pin) {
		return "", c.Unavailable
	}
	return got.Reference, nil
}

// ClaimDispatch is a distinct, authorized supervisor operation. No read,
// including "eligible", is a permit. A failed or ambiguous CAS cannot retry.
func (s SQLAuthority) ClaimDispatch(ctx context.Context) error {
	p := s.Pin
	if !s.live(ctx, p) || s.Primary == nil || s.PermitDispatch == nil {
		return c.Unavailable
	}
	tx, err := s.Primary.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return c.Unavailable
	}
	defer tx.Rollback()
	phase, err := s.origin(ctx, tx, p, true)
	if err != nil || phase != "fresh" || s.PermitDispatch(ctx, tx, p) != nil {
		return c.Denied
	}
	sealed, err := s.protect(ctx, "dispatch", p)
	if err != nil {
		return err
	}
	if err = one(ctx, tx, `UPDATE authority.restart_intent SET phase='dispatched',dispatch_binding=$3
 WHERE environment=$1 AND claim_id=$2 AND phase='fresh'`, s.Environment, s.ClaimID, sealed); err != nil {
		return err
	}
	if !s.live(ctx, p) || tx.Commit() != nil || !s.live(ctx, p) {
		return c.Unavailable
	}
	return nil
}

func (s SQLAuthority) dispatchHead(ctx context.Context, tx *sql.Tx, p RecoveryPin, phase string, permit string) error {
	state, err := s.origin(ctx, tx, p, true)
	if err != nil || state != phase {
		return c.Denied
	}
	var sealed, digest []byte
	if tx.QueryRowContext(ctx, `SELECT dispatch_binding,consumed_digest FROM authority.restart_intent WHERE environment=$1 AND claim_id=$2 FOR UPDATE`,
		s.Environment, s.ClaimID).Scan(&sealed, &digest) != nil {
		return c.Unavailable
	}
	var bound RecoveryPin
	if err = s.decode(ctx, "dispatch", sealed, &bound); err != nil || bound != p {
		return c.Denied
	}
	if phase == "consumed" {
		sum := sha256.Sum256([]byte(permit))
		if permit == "" || subtle.ConstantTimeCompare(digest, sum[:]) != 1 {
			return c.Denied
		}
	} else if phase != "dispatched" || len(digest) != 0 || permit != "" {
		return c.Denied
	}
	return nil
}

func (s SQLAuthority) consume(ctx context.Context, p RecoveryPin) (string, error) {
	if s.Primary == nil || !s.live(ctx, p) {
		return "", c.Denied
	}
	tx, err := s.Primary.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return "", c.Unavailable
	}
	defer tx.Rollback()
	if err = s.dispatchHead(ctx, tx, p, "dispatched", ""); err != nil {
		return "", err
	}
	permit, err := c.NewEventID()
	if err != nil {
		return "", c.Unavailable
	}
	digest := sha256.Sum256([]byte(permit))
	if err = one(ctx, tx, `UPDATE authority.restart_intent SET phase='consumed',consumed_digest=$3
 WHERE environment=$1 AND claim_id=$2 AND phase='dispatched' AND consumed_digest IS NULL`, s.Environment, s.ClaimID, digest[:]); err != nil {
		return "", err
	}
	if !s.live(ctx, p) || tx.Commit() != nil || !s.live(ctx, p) {
		return "", c.Unavailable
	}
	return permit, nil
}
