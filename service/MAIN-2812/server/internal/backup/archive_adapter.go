package backup

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	s "ultratel.local/chat/snapshot"
)

// These handles belong only to the server-side authenticated peer. Current
// must attest the peer, independent primaries, grants and live revocation.
type ArchiveStores struct {
	Zone                              string
	Primary, Deletion                 *sql.DB
	ExportKey, LedgerKey, ApprovalKey ed25519.PublicKey
	Current                           func(context.Context) bool
}

// Sign the canonical JSON of each statement with its independently pinned
// issuer. Binding is the digest of the precise job, policy and operation.
type ArchiveGrant struct {
	Domain, Environment, Action, Job, Snapshot, Target, Challenge, Binding string
	From, Until                                                            time.Time
}
type CaptureStatement struct {
	Domain, Job string
	Manifest    s.Manifest
}
type InventoryStatement struct {
	Domain, Environment, Snapshot, ManifestSHA256, RowsSHA256 string
	DBSeq, Ledger                                             uint64
	Count                                                     int
}
type DeletionStatement struct {
	Domain, Environment string
	Tomb                s.Tomb
}
type HeadStatement struct {
	Domain, Environment string
	Latest              uint64
	From, Until         time.Time
}

const (
	archiveReady uint32 = iota
	archiveOpening
	archiveOriginal
	archiveRestoring
	archivePinned
	archiveReleased
	archiveFailed
	archiveReleasing
)

type ArchiveAdapter struct {
	self                      *ArchiveAdapter
	done                      <-chan struct{}
	deadline                  time.Time
	revoked, failed, checking atomic.Bool
	detached                  atomic.Bool
	readers, probes           atomic.Int64
	view                      context.Context
	viewDone                  <-chan struct{}
	ctx                       context.Context
	stores                    ArchiveStores
	grant                     ArchiveGrant
	mu                        sync.Mutex
	pin                       *sql.Tx
	sealed                    Pin
	original                  string
	stage                     atomic.Uint32
	lastHead                  atomic.Uint64
}

var _ TrustedAdapter = (*ArchiveAdapter)(nil)
var archiveName = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)
var archiveHash = regexp.MustCompile(`^[0-9a-f]{64}$`)

func archiveID(id string) bool {
	return len(id) > 0 && len(id) <= 1024 && utf8.ValidString(id) && strings.TrimSpace(id) == id && strings.IndexFunc(id, unicode.IsControl) < 0
}
func archiveTime(t time.Time) bool {
	return !t.IsZero() && t.Location() == time.UTC && t.Nanosecond()%1000 == 0
}
func archiveDigest(data []byte) string { d := sha256.Sum256(data); return hex.EncodeToString(d[:]) }
func archiveSigned(key ed25519.PublicKey, data, sig []byte, limit int, out any) bool {
	if len(key) != ed25519.PublicKeySize || len(data) == 0 || len(data) > limit || len(sig) != ed25519.SignatureSize ||
		!ed25519.Verify(key, data, sig) || json.Unmarshal(data, out) != nil {
		return false
	}
	canonical, err := json.Marshal(out)
	return err == nil && bytes.Equal(canonical, data)
}

func archiveClock(ctx context.Context, db *sql.DB, ledger bool) (time.Time, error) {
	// Separate schema identities are an additional check, not a substitute for
	// authenticated independent storage. Read clocks only on live primaries.
	var now time.Time
	var ok bool
	if db == nil || peerNil(ctx) || ctx.Err() != nil || db.QueryRowContext(ctx, `SELECT clock_timestamp(),NOT pg_is_in_recovery()
 AND current_user=session_user AND (to_regnamespace('h3_evidence') IS NOT NULL)=$1
 AND (to_regnamespace('h3') IS NULL)=$1
 AND EXISTS(SELECT FROM pg_catalog.pg_roles r WHERE r.rolname=current_user
 AND r.rolcanlogin AND NOT (r.rolsuper OR r.rolbypassrls OR r.rolcreaterole OR r.rolcreatedb OR r.rolreplication))
 AND NOT EXISTS(SELECT FROM pg_catalog.pg_roles r WHERE pg_has_role(current_user,r.oid,'MEMBER')
 AND (r.rolsuper OR r.rolbypassrls OR r.rolcreaterole OR r.rolcreatedb OR r.rolreplication
      OR r.rolname IN ('pg_write_all_data','pg_write_server_files','pg_execute_server_program','pg_maintain')))
 AND NOT EXISTS(SELECT FROM pg_catalog.pg_namespace n WHERE n.nspname IN ('h3','h3_evidence')
 AND has_schema_privilege(current_user,n.oid,'CREATE'))
 AND NOT EXISTS(SELECT FROM pg_catalog.pg_class t JOIN pg_catalog.pg_namespace n ON n.oid=t.relnamespace
 WHERE n.nspname IN ('h3','h3_evidence') AND t.relkind IN ('r','p') AND
 (t.relrowsecurity OR pg_has_role(current_user,t.relowner,'MEMBER') OR pg_has_role(current_user,n.nspowner,'MEMBER')
 OR has_table_privilege(current_user,t.oid,'DELETE,TRUNCATE,TRIGGER')
 OR has_any_column_privilege(current_user,t.oid,'UPDATE,REFERENCES')
 OR CASE WHEN current_setting('server_version_num')::int >= 170000
         THEN has_table_privilege(current_user,t.oid,'MAINTAIN') ELSE false END
 OR ((n.nspname<>'h3' OR t.relname<>'claim') AND has_any_column_privilege(current_user,t.oid,'INSERT'))))`, ledger).Scan(&now, &ok) != nil || !ok || !archiveTime(now.UTC()) || ctx.Err() != nil {
		return time.Time{}, s.Err
	}
	return now.UTC(), nil
}

func archiveChanged(result sql.Result, err error) bool {
	if err != nil || peerNil(result) {
		return false
	}
	n, err := result.RowsAffected()
	return err == nil && n == 1
}

// Sample a previously acquired cancellation channel without calling arbitrary
// context methods at a handoff. A nil channel means a non-cancellable parent.
func archiveActive(done <-chan struct{}) bool {
	select {
	case <-done:
		return false
	default:
		return true
	}
}

// inScope is safe under mu and after Current. Check both the signed time
// interval and the original bounded monotonic deadline.
func (a *ArchiveAdapter) inScope() bool {
	if a == nil || a.self != a || a.revoked.Load() || a.failed.Load() ||
		a.done == nil || !archiveActive(a.done) {
		return false
	}
	now := time.Now()
	return !now.Before(a.grant.From) && now.Before(a.grant.Until) && now.Before(a.deadline)
}

func (a *ArchiveAdapter) live() (ok bool) {
	if a == nil || a.self != a {
		return false
	}
	if !a.checking.CompareAndSwap(false, true) {
		a.invalidateEvidence()
		return false
	}
	// Err and Current can block, re-enter or panic. Publish every failure
	// before another checker can enter, even during panic unwinding.
	defer func() {
		if !ok {
			a.revoked.Store(true)
			a.invalidateEvidence()
		}
		a.checking.Store(false)
	}()
	return a.inScope() && a.stores.Current != nil && !peerNil(a.ctx) &&
		a.ctx.Err() == nil && a.inScope() && a.checkCurrent() && a.inScope()
}

// The cutoff is tightened after each server clock, before admission
// returns the adapter. Current must see the new cutoff even while the
// constructor is still running. The callback borrows this child only.
func (a *ArchiveAdapter) checkCurrent() bool {
	ctx, cancel := context.WithDeadline(a.ctx, a.deadline)
	defer cancel()
	cutoff, ok := ctx.Deadline()
	active := func() bool {
		return ok && !cutoff.After(a.deadline) && ctx.Err() == nil && time.Now().Before(cutoff) && a.inScope()
	}
	return active() && a.stores.Current(ctx) && active()
}

func (a *ArchiveAdapter) clock(db *sql.DB, ledger bool) (time.Time, error) {
	ctx, cancel := context.WithDeadline(a.ctx, a.deadline)
	defer cancel()
	return archiveClock(ctx, db, ledger)
}

// NewArchiveAdapter consumes a signed peer grant once. Recover an ambiguous
// claim through the protected operation record, never by resubmitting it.
func NewArchiveAdapter(ctx context.Context, p ArchiveStores, g ArchiveGrant, sig []byte, binding string) (*ArchiveAdapter, error) {
	if peerNil(ctx) || ctx.Done() == nil || ctx.Err() != nil || p.Primary == nil || p.Deletion == nil || p.Primary == p.Deletion || p.Current == nil ||
		!archiveName.MatchString(p.Zone) || p.Zone != g.Environment || !archiveID(g.Snapshot) || !archiveName.MatchString(g.Job) ||
		!archiveHash.MatchString(binding) || binding != g.Binding || !archiveHash.MatchString(g.Challenge) || g.Domain != "UltraTel/H3/approval/v1" ||
		!archiveTime(g.From) || !archiveTime(g.Until) || !g.Until.After(g.From) {
		return nil, s.Err
	}
	deadline, bounded := ctx.Deadline()
	if !bounded {
		return nil, s.Err
	}
	switch g.Action {
	case "capture":
		if g.Target != "" {
			return nil, s.Err
		}
	case "restore":
		if !archiveID(g.Target) || g.Target == p.Zone {
			return nil, s.Err
		}
	default:
		return nil, s.Err
	}
	seen := map[[ed25519.PublicKeySize]byte]bool{}
	for _, k := range []ed25519.PublicKey{p.ExportKey, p.LedgerKey, p.ApprovalKey} {
		if len(k) != ed25519.PublicKeySize {
			return nil, s.Err
		}
		id := [ed25519.PublicKeySize]byte(k)
		if id == ([ed25519.PublicKeySize]byte{}) || seen[id] {
			return nil, s.Err
		}
		seen[id] = true
	}
	p.ExportKey, p.LedgerKey, p.ApprovalKey = bytes.Clone(p.ExportKey), bytes.Clone(p.LedgerKey), bytes.Clone(p.ApprovalKey)
	data, err := json.Marshal(g)
	if err != nil || !ed25519.Verify(p.ApprovalKey, data, sig) {
		return nil, s.Err
	}
	now := time.Now()
	deadline = now.Add(min(deadline.Sub(now), g.Until.Sub(now)))
	a := &ArchiveAdapter{ctx: ctx, stores: p, grant: g, deadline: deadline}
	a.self = a
	a.done = ctx.Done()
	if !a.live() {
		return nil, s.Err
	}
	for _, ledger := range []bool{false, true} {
		db := p.Primary
		if ledger {
			db = p.Deletion
		}
		started := time.Now()
		now, err := a.clock(db, ledger)
		if err != nil || now.Before(g.From) || !now.Before(g.Until) {
			return nil, s.Err
		}
		// Account conservatively for the clock and driver wait on each cluster.
		// A later wall-clock correction must never lengthen this grant.
		if expires := started.Add(g.Until.Sub(now)); expires.Before(a.deadline) {
			a.deadline = expires
		}
		if !a.live() {
			return nil, s.Err
		}
	}
	claimed := func() bool {
		claim, cancel := context.WithDeadline(ctx, a.deadline)
		defer cancel()
		challenge := sha256.Sum256([]byte(g.Challenge))
		tag, err := hex.DecodeString(binding)
		return err == nil && a.live() && archiveChanged(p.Primary.ExecContext(claim, `INSERT INTO h3.claim(environment,nonce,action,job,snapshot,binding)
 SELECT environment,$2,$3,$4,snapshot,$6 FROM h3.capture WHERE environment=$1 AND snapshot=$5
 AND ($3::text='restore' OR job=$4) AND clock_timestamp()>=$7 AND clock_timestamp()<$8
 ON CONFLICT DO NOTHING`, p.Zone, challenge[:], g.Action, g.Job, g.Snapshot, tag, g.From, g.Until))
	}()
	if !claimed || !a.live() {
		return nil, s.Err
	}
	return a, nil
}

// A probe owns one reservation until its final handoff. Release seals the
// live counters, so detached observers use a separate exclusive reservation.
// Install leave before enter, including for a failed or panicking admission.
type archiveProbe struct {
	source                        *ArchiveAdapter
	stage                         uint32
	tx                            *sql.Tx
	view                          context.Context
	sealed                        Pin
	reserved, detached, delivered bool
}

func (p *archiveProbe) enter(a *ArchiveAdapter, pinOnly bool) bool {
	if a == nil || a.self != a {
		return false
	}
	p.source = a
	p.stage = a.stage.Load()
	if p.stage == archiveReleased {
		p.detached = a.detached.CompareAndSwap(false, true)
		if !p.detached {
			return false
		}
	} else {
		p.reserved = a.reserve(&a.probes)
		if !p.reserved {
			return false
		}
	}
	if !a.mu.TryLock() {
		return false
	}
	defer a.mu.Unlock()
	p.tx, p.view, p.sealed = a.pin, a.view, a.sealed
	if pinOnly && p.stage != archivePinned && p.stage != archiveReleased {
		return false
	}
	return p.valid()
}

// Both admission and publication inspect the same phase under mu.
func (p *archiveProbe) valid() bool {
	a := p.source
	switch p.stage {
	case archivePinned, archiveReleased:
		return a.handoff(p.stage, p.tx)
	case archiveReady, archiveOpening, archiveOriginal, archiveRestoring:
		return a.stage.Load() == p.stage && a.pin == nil && a.inScope()
	}
	return false
}

func (p *archiveProbe) drop() {
	if p.reserved {
		p.source.probes.Add(-1)
		p.reserved = false
	}
	if p.detached {
		p.source.detached.Store(false)
		p.detached = false
	}
}

func (p *archiveProbe) leave() {
	if p.source != nil && !p.delivered {
		p.source.invalidateEvidence()
		p.drop()
	}
}

// Commit only after the last Current and a nonblocking acquisition of mu.
// Drop under mu so release cannot race a successful return.
func (p *archiveProbe) commit() bool {
	if !p.valid() {
		return false
	}
	p.drop()
	p.delivered = true
	return true
}

func (a *ArchiveAdapter) Now() (time.Time, error) {
	var probe archiveProbe
	defer probe.leave()
	if !probe.enter(a, false) || !a.live() {
		return time.Time{}, s.Err
	}
	started := time.Now()
	now, err := a.clock(a.stores.Primary, false)
	if err != nil || now.Before(a.grant.From) || !now.Before(a.grant.Until) || !a.live() || !a.mu.TryLock() {
		return time.Time{}, s.Err
	}
	defer a.mu.Unlock()
	if !now.Add(time.Since(started)).Before(a.grant.Until) || !probe.commit() {
		return time.Time{}, s.Err
	}
	return now, nil
}

func (a *ArchiveAdapter) Head(zone string) (uint64, error) {
	var probe archiveProbe
	defer probe.leave()
	if !probe.enter(a, false) || zone != a.stores.Zone || !a.live() {
		return 0, s.Err
	}
	var data, sig []byte
	var head HeadStatement
	var now time.Time
	started := time.Now()
	err := func() error {
		ctx, cancel := context.WithDeadline(a.ctx, a.deadline)
		defer cancel()
		return a.stores.Deletion.QueryRowContext(ctx, `SELECT body,signature,clock_timestamp() FROM h3_evidence.head
 WHERE environment=$1 AND NOT pg_is_in_recovery()`, zone).Scan(&data, &sig, &now)
	}()
	if err != nil || !a.live() ||
		!archiveSigned(a.stores.LedgerKey, data, sig, 4096, &head) || head.Domain != "UltraTel/H3/head/v1" || head.Environment != zone ||
		!archiveTime(now.UTC()) || now.Before(a.grant.From) || !now.Before(a.grant.Until) ||
		!archiveTime(head.From) || !archiveTime(head.Until) || now.Before(head.From) || !now.Before(head.Until) ||
		!a.live() || !a.mu.TryLock() {
		return 0, s.Err
	}
	defer a.mu.Unlock()
	projected := now.Add(time.Since(started))
	if head.Latest < a.lastHead.Load() || time.Now().Before(head.From) || !time.Now().Before(head.Until) ||
		!projected.Before(head.Until) || !projected.Before(a.grant.Until) || !probe.commit() {
		return 0, s.Err
	}
	a.lastHead.Store(head.Latest)
	return head.Latest, nil
}

func (a *ArchiveAdapter) manifest(ctx context.Context, tx *sql.Tx) (s.Manifest, []byte, error) {
	var data, sig []byte
	var job string
	var seal CaptureStatement
	g := a.grant
	if !a.live() || tx == nil || tx.QueryRowContext(ctx, `SELECT job,body,signature FROM h3.capture
 WHERE environment=$1 AND snapshot=$2`, g.Environment, g.Snapshot).Scan(&job, &data, &sig) != nil ||
		!archiveSigned(a.stores.ExportKey, data, sig, 16<<20, &seal) || seal.Domain != "UltraTel/H3/capture/v1" ||
		!archiveName.MatchString(job) || seal.Job != job || g.Action == "capture" && g.Job != job {
		return s.Manifest{}, nil, s.Err
	}
	m := seal.Manifest
	if m.ID != g.Snapshot || !archiveManifest(m, g.Environment) || m.At.After(time.Now()) || !a.live() {
		return s.Manifest{}, nil, s.Err
	}
	return m, data, nil
}
func archiveView(ctx context.Context, db *sql.DB) (*sql.Tx, error) {
	if peerNil(ctx) || ctx.Err() != nil || db == nil {
		return nil, s.Err
	}
	return db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
}

func (a *ArchiveAdapter) Original(zone, id string) (s.Manifest, bool, error) {
	complete := false
	defer func() {
		if !complete {
			a.invalidateEvidence()
		}
	}()
	if !a.live() || a.grant.Action != "restore" || zone != a.stores.Zone || id != a.grant.Snapshot || !a.stage.CompareAndSwap(archiveReady, archiveOpening) {
		return s.Manifest{}, false, s.Err
	}
	ctx, cancel := context.WithDeadline(a.ctx, a.deadline)
	finish := sync.OnceFunc(cancel)
	defer func() {
		if !complete {
			finish()
		}
	}()
	tx, err := archiveView(ctx, a.stores.Primary)
	if err != nil {
		return s.Manifest{}, false, s.Err
	}
	defer func() {
		if !complete {
			_ = tx.Rollback()
		}
	}()
	m, raw, err := a.manifest(ctx, tx)
	if err != nil || tx.Commit() != nil || !a.live() {
		return s.Manifest{}, false, s.Err
	}
	// Include the signed capture job, item ordering and all manifest fields.
	a.original = archiveDigest(raw)
	m.Items = slices.Clone(m.Items)
	finish()
	if !a.live() {
		return s.Manifest{}, false, s.Err
	}
	if !a.stage.CompareAndSwap(archiveOpening, archiveOriginal) || !a.inScope() {
		return s.Manifest{}, false, s.Err
	}
	complete = true
	return m, true, nil
}

// Inventory structure, digest and independent expected count are attested
// by the deletion authority, never deduced from however many rows arrived.
func (a *ArchiveAdapter) inventory(ctx context.Context, tx *sql.Tx, m s.Manifest, manifest []byte, collect bool) ([]s.Row, int, error) {
	var seal InventoryStatement
	var data, sig []byte
	if !a.live() || tx == nil || a.stores.Deletion.QueryRowContext(ctx, `SELECT body,signature FROM h3_evidence.inventory
 WHERE environment=$1 AND snapshot=$2 AND NOT pg_is_in_recovery()`, m.Environment, m.ID).Scan(&data, &sig) != nil ||
		!archiveSigned(a.stores.LedgerKey, data, sig, 4096, &seal) || seal.Domain != "UltraTel/H3/inventory/v1" ||
		seal.Environment != m.Environment || seal.Snapshot != m.ID || seal.DBSeq != m.DBSeq || seal.Ledger != m.Ledger ||
		seal.ManifestSHA256 != archiveDigest(manifest) || !archiveHash.MatchString(seal.RowsSHA256) || seal.Count < 0 || !a.live() {
		return nil, 0, s.Err
	}
	rows, err := tx.QueryContext(ctx, `SELECT ordinal,body FROM h3.inventory
 WHERE environment=$1 AND snapshot=$2 ORDER BY ordinal`, m.Environment, m.ID)
	if err != nil {
		return nil, 0, s.Err
	}
	defer rows.Close()
	if !a.live() {
		return nil, 0, s.Err
	}
	var result []s.Row
	valid := archiveRows(m)
	digest := sha256.New()
	count := 0
	for rows.Next() {
		var ordinal int
		var raw []byte
		var v s.Row
		if rows.Scan(&ordinal, &raw) != nil || ordinal != count || count >= seal.Count || len(raw) > 65536 || json.Unmarshal(raw, &v) != nil || !valid(v) || !a.live() {
			return nil, 0, s.Err
		}
		body, err := json.Marshal(v)
		if err != nil || !bytes.Equal(body, raw) {
			return nil, 0, s.Err
		}
		digest.Write(body)
		digest.Write([]byte{'\n'})
		if collect {
			result = append(result, v)
		}
		count++
	}
	if rows.Err() != nil || rows.Close() != nil || seal.Count != count || hex.EncodeToString(digest.Sum(nil)) != seal.RowsSHA256 || !a.live() {
		return nil, 0, s.Err
	}
	return result, seal.Count, nil
}

func (a *ArchiveAdapter) RestoreInputs(zone, id string) (s.Ledger, []s.Row, int, bool, error) {
	complete := false
	defer func() {
		if !complete {
			a.invalidateEvidence()
		}
	}()
	fail := func() (s.Ledger, []s.Row, int, bool, error) { return s.Ledger{}, nil, 0, false, s.Err }
	if !a.live() || a.grant.Action != "restore" || zone != a.stores.Zone || id != a.grant.Snapshot || !a.stage.CompareAndSwap(archiveOriginal, archiveRestoring) {
		return fail()
	}
	ctx, cancel := context.WithDeadline(a.ctx, a.deadline)
	finish := sync.OnceFunc(cancel)
	defer func() {
		if !complete {
			finish()
		}
	}()
	tx, err := archiveView(ctx, a.stores.Primary)
	if err != nil {
		return fail()
	}
	defer func() {
		if !complete {
			_ = tx.Rollback()
		}
	}()
	m, raw, err := a.manifest(ctx, tx)
	if err != nil || archiveDigest(raw) != a.original || !a.live() {
		return fail()
	}
	rows, expected, err := a.inventory(ctx, tx, m, raw, true)
	if err != nil || tx.Commit() != nil || !a.live() {
		return fail()
	}
	head, err := a.Head(zone)
	if err != nil || head < m.Ledger {
		return fail()
	}
	records, err := a.stores.Deletion.QueryContext(ctx, `SELECT position,body,signature FROM h3_evidence.tomb
 WHERE environment=$1 AND NOT pg_is_in_recovery() AND position>$2::numeric AND position<=$3::numeric ORDER BY position`, zone, strconv.FormatUint(m.Ledger, 10), strconv.FormatUint(head, 10))
	if err != nil {
		return fail()
	}
	defer func() {
		if !complete {
			_ = records.Close()
		}
	}()
	if !a.live() {
		return fail()
	}
	ledger := s.Ledger{Environment: zone, Snapshot: id, From: m.Ledger, Latest: head}
	offset := m.Ledger
	for records.Next() {
		var pos uint64
		var body, sig []byte
		var statement DeletionStatement
		if records.Scan(&pos, &body, &sig) != nil || pos != offset+1 || !archiveSigned(a.stores.LedgerKey, body, sig, 65536, &statement) ||
			statement.Domain != "UltraTel/H3/deletion/v1" || statement.Environment != zone || statement.Tomb.Offset != pos || !a.live() {
			return fail()
		}
		ledger.Entries = append(ledger.Entries, statement.Tomb)
		offset = pos
	}
	if records.Err() != nil || records.Close() != nil || offset != head {
		return fail()
	}
	finish()
	now, err := a.Now()
	if err != nil || now.Before(m.At) {
		return fail()
	}
	current, err := a.Head(zone)
	if err != nil || current != head || !a.live() {
		return fail()
	}
	ledger.Independent, ledger.Verified, ledger.AtHead = true, true, true
	if _, err = ReconcileRestore(m, zone, now, m.Items, ledger, rows, expected); err != nil {
		return fail()
	}
	// Head checks the grant and signed head bounds after its final Current call.
	if confirmed, err := a.Head(zone); err != nil || confirmed != head || !a.inScope() {
		return fail()
	}
	complete = true
	return ledger, rows, expected, true, nil
}
