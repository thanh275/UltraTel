package host

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"reflect"
	"slices"
	"sync/atomic"
	"time"

	"ultratel.local/chat/internal/admin"
	"ultratel.local/chat/internal/backup"
	inbox "ultratel.local/chat/m5inbox"
	r "ultratel.local/chat/m5runtime"
	s "ultratel.local/chat/snapshot"
	mac "ultratel.local/mac/mac"
)

// PairedArchive is private to the mutually authenticated backup link. The
// signaling side cannot capture, sign, acknowledge or perform a restore.
type PairedArchive struct {
	link     context.Context
	db       *sql.DB
	pins     r.ReceiptPins
	catalog  ArchiveCatalog
	check    func(context.Context, string) error
	pending  func(context.Context) (admin.Event, admin.Schedule, bool, error)
	excluded [4]*sql.DB
	window   *archiveWindow // only on a private operation copy
}

type archiveRequest struct {
	Event    admin.Event
	Schedule admin.Schedule
}

type privateCompletion struct {
	Domain, Job string
	Completion  r.BackupCompletion
}

type privateProof struct {
	Domain string
	Proof  r.MacProof
}

func (q *PairedArchive) live(ctx context.Context) bool {
	if q == nil || !archiveLive(ctx) || !archiveLive(q.link) || q.db == nil || q.check == nil || q.catalog.Current == nil || !q.catalog.Current() {
		return false
	}
	end, ok := ctx.Deadline()
	return ok && time.Now().Before(end) && q.check(ctx, q.pins.Environment) == nil && q.catalog.Current() && archiveLive(q.link) && archiveLive(ctx) &&
		time.Now().Before(end) && (q.window == nil || q.window.active())
}
func (q *PairedArchive) validRequest(req archiveRequest) bool {
	e, p := req.Event, req.Schedule
	if !archiveJobID.MatchString(e.ID) || e.Environment != q.pins.Environment || e.Topic != "backup.run" ||
		e.Target != "system" || e.Recipient.ID != "" || e.Recipient.Generation != 0 || e.Revision < 1 || e.Revision > 9007199254740991 ||
		e.Created.IsZero() || e.Created.Location() != time.UTC || e.Created.Nanosecond()%1000 != 0 || e.Created.After(time.Now()) ||
		p.EveryHours < 1 || p.EveryHours > 8760 || p.KeepDays < 1 || p.KeepDays > 36500 || p.Previous.Location() != time.UTC ||
		p.Previous.Nanosecond()%1000 != 0 || p.Previous.After(time.Now()) {
		return false
	}
	return true
}
func (q *PairedArchive) selected(ctx context.Context, req archiveRequest) bool {
	if !q.live(ctx) || q.pending == nil || !q.validRequest(req) {
		return false
	}
	actual, plan, found, err := q.pending(ctx)
	return err == nil && found && actual == req.Event && plan == req.Schedule && q.live(ctx)
}

// PairArchive binds only Poll to the restricted backup lane. Run the returned
// host with this exact link. The caller owns all pools and the encrypted Mac
// catalog. Terminate the link on disconnect, loss of trust or re-pairing.
func PairArchive(link context.Context, h inbox.BackupHost, store *sql.DB, catalog ArchiveCatalog) (*PairedArchive, inbox.BackupHost, error) {
	fail := func() (*PairedArchive, inbox.BackupHost, error) { return nil, inbox.BackupHost{}, s.Err }
	if !archiveLive(link) || h.Check == nil || h.Poll != nil || h.Store == nil || h.Catalog == nil || store == nil || store == h.Store || store == h.Owner ||
		store == h.Registration || store == h.Policy || h.Store == h.Owner || h.Store == h.Registration || h.Store == h.Policy ||
		h.Pins.Environment != h.Environment || catalog.Zone != h.Environment ||
		len(h.Pins.Control) != ed25519.PublicKeySize || len(h.Pins.Notice) != ed25519.PublicKeySize || len(h.Pins.Mac) != ed25519.PublicKeySize ||
		catalog.Current == nil || catalog.Open == nil || catalog.Seal == nil || catalog.Now == nil {
		return fail()
	}
	// Detach before the first supervisor callback. The lane, queue and
	// returned host must not share mutable key storage.
	h.Pins.Control, h.Pins.Notice, h.Pins.Mac = bytes.Clone(h.Pins.Control), bytes.Clone(h.Pins.Notice), bytes.Clone(h.Pins.Mac)
	ctx, cancel := context.WithTimeout(link, 5*time.Second)
	defer cancel()
	if h.Check(ctx, h.Environment) != nil {
		return fail()
	}
	lane, err := r.NewBackupLane(ctx, h.Store, h.Catalog, h.Pins)
	if err != nil {
		return fail()
	}
	var isolated bool
	if store.QueryRowContext(ctx, `SELECT current_user=session_user AND NOT pg_is_in_recovery()
 AND to_regnamespace('mac_archive') IS NOT NULL AND to_regnamespace('d1') IS NULL
 AND to_regnamespace('h3') IS NULL AND to_regnamespace('h3_evidence') IS NULL
 AND NOT EXISTS(SELECT FROM pg_catalog.pg_class t JOIN pg_catalog.pg_namespace n ON n.oid=t.relnamespace
 WHERE n.nspname='mac_archive' AND t.relkind IN ('r','p') AND (t.relrowsecurity
 OR pg_has_role(current_user,t.relowner,'MEMBER') OR has_table_privilege(current_user,t.oid,'DELETE,TRUNCATE,TRIGGER')
 OR (t.relname<>'jobs' AND has_any_column_privilege(current_user,t.oid,'UPDATE'))))`).Scan(&isolated) != nil || !isolated {
		return fail()
	}
	pins := h.Pins
	pins.Control, pins.Notice, pins.Mac = bytes.Clone(pins.Control), bytes.Clone(pins.Notice), bytes.Clone(pins.Mac)
	q := &PairedArchive{link: link, db: store, pins: pins, catalog: catalog, check: h.Check, pending: lane.Pending,
		excluded: [4]*sql.DB{h.Store, h.Owner, h.Registration, h.Policy}}
	if !q.live(ctx) {
		return fail()
	}
	h.Poll = q.Poll
	return q, h, nil
}
func (q *PairedArchive) HealthProof() ArchiveHealthProof {
	return ArchiveHealthProof{Mac: bytes.Clone(q.pins.Mac), Read: q.ReadProof}
}

func archiveCanonical(data []byte, v any, limit int) bool {
	if len(data) == 0 || len(data) > limit || json.Unmarshal(data, v) != nil {
		return false
	}
	b, err := json.Marshal(v)
	return err == nil && bytes.Equal(data, b)
}
func (q *PairedArchive) seal(ctx context.Context, value any) ([]byte, error) {
	data, err := json.Marshal(value)
	if err != nil || len(data) > archiveMetadataLimit || !q.live(ctx) {
		return nil, s.Err
	}
	sealed, err := q.catalog.Seal(bytes.Clone(data))
	if err != nil || len(sealed) == 0 || len(sealed) > archiveMetadataLimit || bytes.Equal(data, sealed) {
		return nil, s.Err
	}
	sealed = bytes.Clone(sealed)
	if !q.live(ctx) {
		return nil, s.Err
	}
	back, err := q.catalog.Open(bytes.Clone(sealed))
	if err != nil || !bytes.Equal(back, data) || !q.live(ctx) {
		return nil, s.Err
	}
	return sealed, nil
}
func (q *PairedArchive) open(ctx context.Context, sealed []byte, v any) bool {
	if !q.live(ctx) || len(sealed) == 0 || len(sealed) > archiveMetadataLimit {
		return false
	}
	plain, err := q.catalog.Open(bytes.Clone(sealed))
	return err == nil && !bytes.Equal(sealed, plain) && archiveCanonical(plain, v, archiveMetadataLimit) && q.live(ctx)
}
func archiveChange(res sql.Result, err error) bool {
	if err != nil || res == nil {
		return false
	}
	n, err := res.RowsAffected()
	return err == nil && n == 1
}

// Poll coalesces an exact event and schedule. Even a successful signal
// returns nil until a signed original has been durably published.
func (q *PairedArchive) Poll(ctx context.Context, e admin.Event, plan admin.Schedule) (*r.MacProof, error) {
	req := archiveRequest{e, plan}
	if !q.selected(ctx, req) {
		return nil, s.Err
	}
	raw, err := json.Marshal(req)
	if err != nil || len(raw) > 4096 {
		return nil, s.Err
	}
	tx, err := q.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return nil, s.Err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, `INSERT INTO mac_archive.jobs(environment,job,request)
 VALUES($1,$2,$3) ON CONFLICT(environment,job) DO NOTHING`, e.Environment, e.ID, raw); err != nil {
		return nil, s.Err
	}
	var saved []byte
	var phase string
	var snapshot sql.NullString
	if tx.QueryRowContext(ctx, `SELECT j.request,j.phase,h.snapshot FROM mac_archive.jobs j
 LEFT JOIN mac_archive.history h USING(environment,job) WHERE j.environment=$1 AND j.job=$2`,
		e.Environment, e.ID).Scan(&saved, &phase, &snapshot) != nil || !bytes.Equal(saved, raw) ||
		!q.selected(ctx, req) || tx.Commit() != nil || !q.selected(ctx, req) {
		return nil, s.Err
	}
	if phase != "complete" {
		return nil, nil
	}
	if !snapshot.Valid {
		return nil, s.Err
	}
	proof, err := q.ReadProof(ctx, e.Environment, snapshot.String)
	if err != nil || proof.Final.Event != e || proof.Completion.Schedule != plan || !q.selected(ctx, req) {
		return nil, s.Err
	}
	return &proof, nil
}

// Offered returns only unclaimed work. A crash in running or signing requires
// reconciliation by the protected supervisor, never a fresh claim or signature.
func (q *PairedArchive) Offered(ctx context.Context) (admin.Event, admin.Schedule, bool, error) {
	fail := func() (admin.Event, admin.Schedule, bool, error) {
		return admin.Event{}, admin.Schedule{}, false, s.Err
	}
	if !q.live(ctx) {
		return fail()
	}
	e, p, ok, err := q.pending(ctx)
	if err != nil || !q.live(ctx) {
		return fail()
	}
	if !ok {
		return admin.Event{}, admin.Schedule{}, false, nil
	}
	var data []byte
	err = q.db.QueryRowContext(ctx, archiveOffer, e.Environment, e.ID, archivePrevious(p)).Scan(&data)
	if err == sql.ErrNoRows && q.live(ctx) {
		return admin.Event{}, admin.Schedule{}, false, nil
	}
	var req archiveRequest
	if err != nil || !archiveCanonical(data, &req, 4096) || req.Event != e || req.Schedule != p || !q.selected(ctx, req) {
		return fail()
	}
	return e, p, true, nil
}

// ReadProof serves the same signed original to the private settlement and
// health readers, including after D1 has settled the outbox.
func (q *PairedArchive) ReadProof(ctx context.Context, zone, id string) (r.MacProof, error) {
	var none r.MacProof
	if !q.live(ctx) || zone != q.pins.Environment || !archiveText(id) {
		return none, s.Err
	}
	var body, receipt, completion, capsule []byte
	var at time.Time
	var job string
	if q.db.QueryRowContext(ctx, `SELECT j.job,j.request,h.completed,h.receipt,h.completion,p.capsule
 FROM mac_archive.jobs j JOIN mac_archive.history h USING(environment,job)
 JOIN mac_archive.proofs p USING(environment,job)
 WHERE j.environment=$1 AND h.snapshot=$2 AND j.phase='complete'`, zone, id).Scan(&job, &body, &at, &receipt, &completion, &capsule) != nil {
		return none, s.Err
	}
	var req archiveRequest
	var last s.Receipt
	var original privateCompletion
	var saved privateProof
	if !archiveCanonical(body, &req, 4096) || !q.validRequest(req) || !archiveCanonical(receipt, &last, 4096) || last.Snapshot != id || last.Environment != zone || !last.At.Equal(at) ||
		!q.open(ctx, completion, &original) || original.Domain != "UltraTel/H3/completion/v1" || original.Job != job ||
		!q.open(ctx, capsule, &saved) || saved.Domain != "UltraTel/H3/proof/v1" || saved.Proof.Final.Event != req.Event || req.Event.ID != job ||
		req.Schedule != saved.Proof.Completion.Schedule || !reflect.DeepEqual(original.Completion, saved.Proof.Completion) ||
		!acceptedMacCompletion(saved.Proof, q.pins.Mac, zone, last) || !q.live(ctx) {
		return none, s.Err
	}
	return saved.Proof, nil
}

func (q *PairedArchive) History(ctx context.Context, zone string) ([]s.Receipt, error) {
	if !q.live(ctx) || zone != q.pins.Environment {
		return nil, s.Err
	}
	rows, err := q.db.QueryContext(ctx, `SELECT snapshot,completed,receipt FROM mac_archive.history WHERE environment=$1 ORDER BY completed DESC`, zone)
	if err != nil {
		return nil, s.Err
	}
	defer rows.Close()
	var history []s.Receipt
	for rows.Next() {
		var raw []byte
		var at time.Time
		var id string
		var v s.Receipt
		if rows.Scan(&id, &at, &raw) != nil || !archiveCanonical(raw, &v, 4096) || v.Environment != zone || id != v.Snapshot ||
			v.At.Location() != time.UTC || !v.At.Equal(at) || v.At.Nanosecond()%1000 != 0 || v.At.IsZero() || v.At.After(time.Now()) ||
			v.Items < 3 || v.Bytes < int64(v.Items) {
			return nil, s.Err
		}
		history = append(history, v)
	}
	if rows.Err() != nil || rows.Close() != nil || !q.live(ctx) {
		return nil, s.Err
	}
	return history, nil
}

// ArchiveBinding is signed by the independent peer approval authority.
// The manual bit is explicit and never inferred from a schedule or job ID.
func ArchiveBinding(e admin.Event, plan admin.Schedule, manual bool) (string, error) {
	raw, err := json.Marshal(struct {
		Domain   string
		Event    admin.Event
		Schedule admin.Schedule
		Manual   bool
	}{"UltraTel/H3/backup-job/v1", e, plan, manual})
	if err != nil {
		return "", s.Err
	}
	digest := sha256.Sum256(raw)
	return hex.EncodeToString(digest[:]), nil
}

func archivePolicy(e admin.Event, p admin.Schedule) mac.Policy {
	return mac.Policy{Zone: e.Environment, Every: time.Duration(p.EveryHours) * time.Hour, Retention: time.Duration(p.KeepDays) * 24 * time.Hour}
}

// Offer and claim work only against the exact previously settled history.
// The active-job index remains the arbiter across competing processes.
const archiveOffer = `SELECT request FROM mac_archive.jobs
 WHERE environment=$1 AND job=$2 AND phase='queued' AND claim IS NULL
 AND NOT EXISTS(SELECT FROM mac_archive.jobs active WHERE active.environment=$1 AND active.phase IN ('running','captured','signing'))
 AND (SELECT max(completed) FROM mac_archive.history WHERE environment=$1) IS NOT DISTINCT FROM $3::timestamptz`

func archivePrevious(p admin.Schedule) sql.NullTime {
	return sql.NullTime{Time: p.Previous, Valid: !p.Previous.IsZero()}
}

type archiveClaim struct {
	queue      *PairedArchive
	req        archiveRequest
	raw, claim []byte
	adapter    *backup.ArchiveAdapter
	snapshot   string
}

func (c *archiveClaim) owns(ctx context.Context, phase string) bool {
	q, e := c.queue, c.req.Event
	var ok bool
	return q.live(ctx) && q.db.QueryRowContext(ctx, `SELECT true FROM mac_archive.jobs
 WHERE environment=$1 AND job=$2 AND request=$3 AND claim=$4 AND phase=$5`,
		e.Environment, e.ID, c.raw, c.claim, phase).Scan(&ok) == nil && ok && q.live(ctx)
}

func (c *archiveClaim) current(ctx context.Context, phase string) bool {
	return c.owns(ctx, phase) && c.queue.selected(ctx, c.req)
}

// A single transaction attempts each phase change once. Even a successful
// update rolls back on a lost grant before commit. A commit error is terminal:
// only the supervisor may reconcile its persisted outcome.
func (c *archiveClaim) transition(ctx context.Context, guard func() bool, query string, args ...any) bool {
	tx, err := c.queue.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return false
	}
	defer tx.Rollback()
	return guard() && archiveChange(tx.ExecContext(ctx, query, args...)) && guard() && tx.Commit() == nil && guard()
}

// A successful Pinned probe checks peer revocation, the server-adjusted
// grant deadline and the original view (or a clean release). Do this after
// selection and all local callbacks, including while a Mac transaction owns
// its connection. Never re-enter the Mac pool from within that transaction.
func (c *archiveClaim) authorized(ctx context.Context, expected backup.Pin) bool {
	return c.queue.selected(ctx, c.req) && c.confirmed(ctx, expected)
}

// Once publication commits, the receiver can settle immediately. The exact
// stored original and the live peer remain mandatory even after settlement.
func (c *archiveClaim) confirmed(ctx context.Context, expected backup.Pin) bool {
	if !c.queue.live(ctx) || expected.Manifest.ID != c.snapshot {
		return false
	}
	pin, err := c.adapter.Pinned()
	// Comparing a large manifest can itself span the deadline. End on a
	// fresh probe of that same immutable view, never another local callback.
	return err == nil && reflect.DeepEqual(pin, expected) && c.queue.window.pinned(c.adapter)
}

func (c *archiveClaim) appendCAS(ctx context.Context, zone string, previous, next s.Receipt) error {
	q, e, p := c.queue, c.req.Event, c.req.Schedule
	if zone != e.Environment || previous.At != p.Previous || next.Environment != zone || !next.At.After(previous.At) ||
		next.At.Location() != time.UTC || next.At.Nanosecond()%1000 != 0 || next.At.After(time.Now()) ||
		next.Watermark < previous.Watermark || !c.current(ctx, "running") {
		return s.Err
	}
	pin, err := c.adapter.Pinned()
	if err != nil {
		return s.Err
	}
	m, err := backup.Seal(pin)
	if err != nil || m.Environment != zone || m.ID != c.snapshot || m.At.Before(e.Created) || !m.At.After(p.Previous) || m.At.After(next.At) ||
		m.At.Location() != time.UTC || m.At.Nanosecond()%1000 != 0 || next != archiveReceipt(m, next.At) {
		return s.Err
	}
	receipt, err := json.Marshal(next)
	if err != nil || len(receipt) > 4096 {
		return s.Err
	}
	completion := r.BackupCompletion{Pin: pin, Receipt: next, Schedule: p}
	sealed, err := q.seal(ctx, privateCompletion{"UltraTel/H3/completion/v1", e.ID, completion})
	if err != nil || !c.authorized(ctx, pin) {
		return s.Err
	}
	tx, err := q.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return s.Err
	}
	defer tx.Rollback()
	if !c.authorized(ctx, pin) || !archiveChange(tx.ExecContext(ctx, `UPDATE mac_archive.jobs SET phase='captured'
 WHERE environment=$1 AND job=$2 AND request=$3 AND claim=$4 AND phase='running'`, zone, e.ID, c.raw, c.claim)) {
		return s.Err
	}
	var raw []byte
	var last s.Receipt
	err = tx.QueryRowContext(ctx, `SELECT receipt FROM mac_archive.history WHERE environment=$1 ORDER BY completed DESC LIMIT 1`, zone).Scan(&raw)
	if err != sql.ErrNoRows && (err != nil || !archiveCanonical(raw, &last, 4096)) || last != previous {
		return s.Err
	}
	if !c.authorized(ctx, pin) || !archiveChange(tx.ExecContext(ctx, `INSERT INTO mac_archive.history(environment,job,snapshot,completed,receipt,completion)
 VALUES($1,$2,$3,$4,$5,$6)`, zone, e.ID, next.Snapshot, next.At, receipt, sealed)) ||
		!c.authorized(ctx, pin) || tx.Commit() != nil || !c.authorized(ctx, pin) {
		return s.Err
	}
	return nil
}

func (c *archiveClaim) readBack(ctx context.Context, job ArchiveJob) (r.BackupCompletion, error) {
	var none r.BackupCompletion
	q, e := c.queue, c.req.Event
	if !q.live(ctx) || job.Root == nil || job.Catalog.Current == nil || !job.Catalog.Current() {
		return none, s.Err
	}
	var data, receipt []byte
	var id string
	var completed time.Time
	if q.db.QueryRowContext(ctx, `SELECT h.completion,h.receipt,h.snapshot,h.completed FROM mac_archive.history h
 JOIN mac_archive.jobs j USING(environment,job) WHERE h.environment=$1 AND h.job=$2 AND j.request=$3
 AND j.claim=$4 AND j.phase IN ('captured','signing') AND NOT EXISTS(SELECT FROM mac_archive.history newer
 WHERE newer.environment=h.environment AND newer.completed>h.completed)`, e.Environment, e.ID, c.raw, c.claim).Scan(&data, &receipt, &id, &completed) != nil {
		return none, s.Err
	}
	var v privateCompletion
	var last s.Receipt
	if !archiveCanonical(receipt, &last, 4096) || last.Environment != e.Environment || last.Snapshot != id || id != c.snapshot ||
		!last.At.Equal(completed) || !q.open(ctx, data, &v) || v.Domain != "UltraTel/H3/completion/v1" || v.Job != e.ID ||
		v.Completion.Receipt != last || v.Completion.Schedule != c.req.Schedule {
		return none, s.Err
	}
	pin, err := c.adapter.Pinned()
	if err != nil || !reflect.DeepEqual(pin, v.Completion.Pin) {
		return none, s.Err
	}
	name, err := job.Catalog.name(last.Snapshot)
	if err != nil {
		return none, s.Err
	}
	disk := archiveDisk{root: job.Root, live: func() bool { return archiveLive(ctx) && archiveLive(q.link) && job.Catalog.Current() }}
	blob, err := disk.read(name, archiveMetadataLimit)
	if err != nil {
		return none, s.Err
	}
	record, err := job.Catalog.decode(last.Snapshot, blob)
	if err != nil || record.Receipt != last || !reflect.DeepEqual(record.Manifest, pin.Manifest) || !c.authorized(ctx, pin) {
		return none, s.Err
	}
	return v.Completion, nil
}

func (c *archiveClaim) finish(ctx context.Context, job ArchiveJob, signer crypto.Signer, at time.Time) error {
	q, e := c.queue, c.req.Event
	completion, err := c.readBack(ctx, job)
	if err != nil || completion.Receipt.At != at || !c.current(ctx, "captured") || !c.queue.window.pinned(c.adapter) {
		return s.Err
	}
	// This durable transition precedes the sole signer invocation. Never try to
	// sign again if either the HSM or persistence outcome becomes uncertain.
	if !c.transition(ctx, func() bool { return c.authorized(ctx, completion.Pin) }, `UPDATE mac_archive.jobs SET phase='signing'
 WHERE environment=$1 AND job=$2 AND request=$3 AND claim=$4 AND phase='captured'`, e.Environment, e.ID, c.raw, c.claim) {
		return s.Err
	}
	live := func(call context.Context) bool {
		return c.owns(call, "signing") && c.authorized(call, completion.Pin)
	}
	proof, err := r.SignMacCompletion(ctx, q.pins, e, completion, signer,
		func(call context.Context, zone, id string) (r.BackupCompletion, error) {
			if zone != e.Environment || id != e.ID || !live(call) {
				return r.BackupCompletion{}, s.Err
			}
			return c.readBack(call, job)
		}, live)
	if err != nil || proof.Final.Event != e || !reflect.DeepEqual(proof.Completion, completion) ||
		!acceptedMacCompletion(proof, q.pins.Mac, e.Environment, completion.Receipt) || !live(ctx) {
		return s.Err
	}
	capsule, err := q.seal(ctx, privateProof{"UltraTel/H3/proof/v1", proof})
	if err != nil || !live(ctx) {
		return s.Err
	}
	tx, err := q.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return s.Err
	}
	defer tx.Rollback()
	if !c.authorized(ctx, completion.Pin) || !archiveChange(tx.ExecContext(ctx, `UPDATE mac_archive.jobs SET phase='complete'
 WHERE environment=$1 AND job=$2 AND request=$3 AND claim=$4 AND phase='signing'`, e.Environment, e.ID, c.raw, c.claim)) ||
		!c.authorized(ctx, completion.Pin) ||
		!archiveChange(tx.ExecContext(ctx, `INSERT INTO mac_archive.proofs(environment,job,capsule) VALUES($1,$2,$3)`, e.Environment, e.ID, capsule)) ||
		!c.authorized(ctx, completion.Pin) || tx.Commit() != nil || !c.confirmed(ctx, completion.Pin) {
		return s.Err
	}
	original, err := q.ReadProof(ctx, e.Environment, completion.Receipt.Snapshot)
	if err != nil || !reflect.DeepEqual(original, proof) || !c.owns(ctx, "complete") || !c.confirmed(ctx, completion.Pin) {
		return s.Err
	}
	return nil
}

// ArchivePeer is the server-owned side of the authenticated link. Provision
// its stores independently from both the Mac queue and D1. Never pass database
// handles, signing keys or raw archive bytes through Poll.
type ArchivePeer struct {
	Stores    backup.ArchiveStores
	Grant     backup.ArchiveGrant
	Signature []byte
}

// Copy trust inputs before invoking the signer or any supervisor callback.
func (q *PairedArchive) detach(peer ArchivePeer) (ArchivePeer, error) {
	if q == nil || peer.Stores.Zone != q.pins.Environment || peer.Grant.Environment != q.pins.Environment ||
		peer.Stores.Current == nil || len(peer.Signature) != ed25519.SignatureSize ||
		peer.Stores.Primary == peer.Stores.Deletion {
		return ArchivePeer{}, s.Err
	}
	for _, db := range []*sql.DB{peer.Stores.Primary, peer.Stores.Deletion} {
		if db == nil || db == q.db || slices.Contains(q.excluded[:], db) {
			return ArchivePeer{}, s.Err
		}
	}
	seen := make(map[[ed25519.PublicKeySize]byte]bool)
	for _, key := range []ed25519.PublicKey{q.pins.Mac, q.pins.Control, q.pins.Notice,
		peer.Stores.ExportKey, peer.Stores.LedgerKey, peer.Stores.ApprovalKey} {
		if len(key) != ed25519.PublicKeySize {
			return ArchivePeer{}, s.Err
		}
		id := [ed25519.PublicKeySize]byte(key)
		if id == ([ed25519.PublicKeySize]byte{}) || seen[id] {
			return ArchivePeer{}, s.Err
		}
		seen[id] = true
	}
	peer.Stores.ExportKey = bytes.Clone(peer.Stores.ExportKey)
	peer.Stores.LedgerKey = bytes.Clone(peer.Stores.LedgerKey)
	peer.Stores.ApprovalKey = bytes.Clone(peer.Stores.ApprovalKey)
	peer.Signature = bytes.Clone(peer.Signature)
	return peer, nil
}

// Cache the signals once. After the adapter checks the adjusted deadline
// and evidence under its own lock, only nonblocking local checks may follow.
type archiveWindow struct {
	operation, link, parent <-chan struct{}
	from, until, end        time.Time
	bound                   atomic.Pointer[archiveAdmission]
}

// One publication transfers the exact server cutoff, its cancellable context
// and the identity of the admitted adapter to all existing catalog closures.
type archiveAdmission struct {
	adapter  *backup.ArchiveAdapter
	deadline time.Time
	ctx      context.Context
	done     <-chan struct{}
	cancel   context.CancelFunc
}

func (w *archiveWindow) bind(ctx context.Context, a *backup.ArchiveAdapter) (*archiveAdmission, error) {
	deadline, ok := a.AdmissionDeadline()
	if !ok || !w.active() {
		return nil, s.Err
	}
	call, cancel := context.WithDeadline(ctx, deadline)
	admission := &archiveAdmission{adapter: a, deadline: deadline, ctx: call, done: call.Done(), cancel: cancel}
	if !w.bound.CompareAndSwap(nil, admission) {
		cancel()
		return nil, s.Err
	}
	// The operation's existing deferred cleanup owns cancel from this point.
	if !w.active() {
		return nil, s.Err
	}
	return admission, nil
}

func (w *archiveWindow) active() bool {
	if w == nil || w.operation == nil || w.link == nil || w.parent == nil {
		return false
	}
	bound := w.bound.Load()
	if bound != nil {
		select {
		case <-bound.done:
			return false
		default:
		}
		// Pure local observations are safe during an adapter approval check.
		// The timer may be scheduled late, so always compare the actual cap.
		deadline, ok := bound.adapter.AdmissionDeadline()
		if !ok || deadline != bound.deadline {
			return false
		}
	}
	select {
	case <-w.operation:
		return false
	case <-w.link:
		return false
	case <-w.parent:
		return false
	default:
		now := time.Now()
		return !now.Before(w.from) && now.Before(w.until) && now.Before(w.end) &&
			(bound == nil || now.Before(bound.deadline)) && w.bound.Load() == bound
	}
}

// Outside a capture pin Now checks both the peer and the adjusted monotonic
// deadline. Never borrow another primary connection while a view is pinned.
func (w *archiveWindow) admitted(a *backup.ArchiveAdapter) bool {
	if !w.active() {
		return false
	}
	if b := w.bound.Load(); b == nil || b.adapter != a {
		return false
	}
	_, err := a.Now()
	return err == nil && w.active()
}

// Pinned validates the active view or a clean release. The adapter samples
// the peer and then checks its exact adjusted deadline and stage before it
// hands off the immutable pin. Do not call catalog or context methods here.
func (w *archiveWindow) pinned(a *backup.ArchiveAdapter) bool {
	if !w.active() {
		return false
	}
	if b := w.bound.Load(); b == nil || b.adapter != a {
		return false
	}
	_, err := a.Pinned()
	return err == nil && w.active()
}

func (w *archiveWindow) captureCodec(a *backup.ArchiveAdapter, codec func([]byte) ([]byte, error)) func([]byte) ([]byte, error) {
	return func(data []byte) ([]byte, error) {
		if !w.pinned(a) {
			return nil, s.Err
		}
		result, err := codec(data)
		if err != nil || len(result) == 0 || len(result) > archiveMetadataLimit {
			return nil, s.Err
		}
		result = bytes.Clone(result)
		if !w.pinned(a) {
			return nil, s.Err
		}
		return result, nil
	}
}

// Use private copies. A short-lived approval must never be installed on the
// long-lived poll, health or history readers. Latch loss of authority by
// cancelling this operation, even if a later callback would return true.
func (q *PairedArchive) scoped(ctx context.Context, peer *ArchivePeer, job *ArchiveJob) (*PairedArchive, context.Context, func(), error) {
	if !q.live(ctx) || job.Root == nil || job.Catalog.Zone != q.pins.Environment || job.Catalog.Current == nil ||
		job.Catalog.Open == nil || job.Catalog.Now == nil || archiveJobNil(job.Environment) {
		return nil, nil, nil, s.Err
	}
	until := peer.Grant.Until
	if linkEnd, ok := q.link.Deadline(); ok && linkEnd.Before(until) {
		until = linkEnd
	}
	now := time.Now()
	call, cancel := context.WithDeadline(ctx, now.Add(until.Sub(now)))
	window := &archiveWindow{}
	var stop func() bool
	done := func() {
		defer cancel()
		if bound := window.bound.Load(); bound != nil {
			bound.cancel()
		}
		if stop != nil {
			stop()
		}
	}
	ready := false
	defer func() {
		if !ready {
			done()
		}
	}()
	stop = context.AfterFunc(q.link, cancel)
	end, ok := call.Deadline()
	if !ok {
		return nil, nil, nil, s.Err
	}
	window.operation, window.link, window.parent = call.Done(), q.link.Done(), ctx.Done()
	window.from, window.until, window.end = peer.Grant.From, peer.Grant.Until, now.Add(end.Sub(now))
	local := *q
	local.window = window
	volume, catalog, approval := job.Catalog.Current, q.catalog.Current, peer.Stores.Current
	// During construction the adapter may know a shorter deadline than
	// the outer context. Keep that probe alive through each of these calls.
	observe := func(probe context.Context) bool {
		cutoff, bounded := probe.Deadline()
		alive := func() bool {
			return bounded && probe.Err() == nil && window.active() && time.Now().Before(cutoff)
		}
		if !alive() || !volume() || !alive() || !catalog() || !alive() || !approval(probe) || !alive() {
			cancel()
			return false
		}
		return true
	}
	// No adapter I/O or re-entrant reservation from the Current callback.
	peer.Stores.Current = observe
	current := func() bool {
		if bound := window.bound.Load(); bound != nil {
			return observe(bound.ctx)
		}
		return observe(call)
	}
	local.catalog.Current, job.Catalog.Current = current, current
	// Clock callbacks can block, including the second sample after Seal.
	// Use the original clock and the independent current closure to avoid
	// entering the wrapped catalog recursively.
	clock := func(read func() time.Time) func() time.Time {
		return func() time.Time {
			if !current() {
				return time.Time{}
			}
			at := read()
			if !current() {
				return time.Time{}
			}
			return at
		}
	}
	local.catalog.Now, job.Catalog.Now = clock(q.catalog.Now), clock(job.Catalog.Now)
	if !local.live(call) {
		return nil, nil, nil, s.Err
	}
	ready = true
	return &local, call, done, nil
}

// The peer adapter owns the sole grant consumption. Read back the exact nonce,
// operation, policy binding and original capture before local admission. A
// restore may have its own operation ID, separate from the original capture ID.
// No new claim or retry on any ambiguous result.
func (peer ArchivePeer) admit(ctx context.Context, binding, capture string, job *ArchiveJob, window *archiveWindow) (*archiveAdmission, []byte, error) {
	g := peer.Grant
	tag, err := hex.DecodeString(binding)
	if err != nil || len(tag) != sha256.Size || binding != g.Binding || !job.Catalog.Current() {
		return nil, nil, s.Err
	}
	a, err := backup.NewArchiveAdapter(ctx, peer.Stores, g, peer.Signature, binding)
	if err != nil {
		return nil, nil, s.Err
	}
	admission, err := window.bind(ctx, a)
	if err != nil || !window.admitted(a) {
		return nil, nil, s.Err
	}
	claim := sha256.Sum256([]byte(g.Challenge))
	var found bool
	if peer.Stores.Primary.QueryRowContext(admission.ctx, `SELECT true FROM h3.claim c
 JOIN h3.capture k USING(environment,snapshot)
 WHERE c.environment=$1 AND c.nonce=$2 AND c.action=$3 AND c.job=$4 AND c.snapshot=$5
 AND c.binding=$6 AND c.claimed>=$7 AND c.claimed<$8 AND k.job=$9
 AND NOT pg_is_in_recovery() AND clock_timestamp()>=$7 AND clock_timestamp()<$8`,
		g.Environment, claim[:], g.Action, g.Job, g.Snapshot, tag, g.From, g.Until, capture).Scan(&found) != nil ||
		!found || !window.active() {
		return nil, nil, s.Err
	}
	job.Authority, err = backup.NewAuthority(g.Environment, a)
	if err != nil || !window.admitted(a) {
		return nil, nil, s.Err
	}
	return admission, claim[:], nil
}

// Capture executes an already offered job on the authenticated Mac worker,
// outside the lane poll. ArchiveJob still consumes its fresh MFA grant and
// checks the exclusive encrypted volume, disk digests and history CAS.
func (q *PairedArchive) Capture(ctx context.Context, e admin.Event, p admin.Schedule, manual bool, peer ArchivePeer, job ArchiveJob, signer crypto.Signer) (err error) {
	defer func() {
		if recover() != nil {
			err = s.Err
		}
	}()
	peer, err = q.detach(peer)
	if err != nil {
		return s.Err
	}
	req := archiveRequest{e, p}
	if !q.selected(ctx, req) || archiveJobNil(signer) || job.Allow == nil || job.Catalog.Zone != e.Environment ||
		!archiveJobNil(job.Authority) || job.History != nil || job.AppendCAS != nil || job.Source != nil ||
		peer.Grant.Action != "capture" || peer.Grant.Job != e.ID {
		return s.Err
	}
	q, call, done, err := q.scoped(ctx, &peer, &job)
	if err != nil {
		return s.Err
	}
	defer done()
	binding, err := ArchiveBinding(e, p, manual)
	if err != nil || binding != peer.Grant.Binding {
		return s.Err
	}
	raw, err := json.Marshal(req)
	if err != nil {
		return s.Err
	}
	public, ok := signer.Public().(ed25519.PublicKey)
	if !ok || !bytes.Equal(public, q.pins.Mac) || job.Lock == nil || job.Catalog.Seal == nil || !q.selected(call, req) {
		return s.Err
	}
	var offered []byte
	if q.db.QueryRowContext(call, archiveOffer, e.Environment, e.ID, archivePrevious(p)).Scan(&offered) != nil ||
		!bytes.Equal(offered, raw) || !q.selected(call, req) {
		return s.Err
	}
	admission, claim, err := peer.admit(call, binding, e.ID, &job, q.window)
	if err != nil {
		return s.Err
	}
	call, adapter := admission.ctx, admission.adapter
	if !q.selected(call, req) || !q.window.admitted(adapter) {
		return s.Err
	}
	c := archiveClaim{queue: q, req: req, raw: raw, claim: claim, adapter: adapter, snapshot: peer.Grant.Snapshot}
	if !c.transition(call, func() bool { return q.selected(call, req) && q.window.admitted(adapter) }, `UPDATE mac_archive.jobs SET claim=$4,phase='running'
 WHERE environment=$1 AND job=$2 AND request=$3 AND phase='queued' AND claim IS NULL
 AND (SELECT max(completed) FROM mac_archive.history WHERE environment=$1) IS NOT DISTINCT FROM $5::timestamptz`,
		e.Environment, e.ID, raw, c.claim, archivePrevious(p)) || !c.current(call, "running") || !q.window.admitted(adapter) {
		return s.Err
	}
	allow := job.Allow
	job.Allow = func(ctx context.Context, policy mac.Policy, bit bool) error {
		if !q.selected(ctx, req) || !q.window.admitted(adapter) || allow(ctx, policy, bit) != nil ||
			!q.selected(ctx, req) || !q.window.admitted(adapter) {
			return s.Err
		}
		return nil
	}
	// These callbacks are only used for this capture after PinSnapshot.
	// The history reader also opens older records before pinning, so keep
	// its normal catalog.Open independent of capture-only evidence.
	q.catalog.Seal = q.window.captureCodec(adapter, q.catalog.Seal)
	q.catalog.Open = q.window.captureCodec(adapter, q.catalog.Open)
	job.Catalog.Seal = q.window.captureCodec(adapter, job.Catalog.Seal)
	job.Source = adapter.Source
	job.History = q.History
	job.AppendCAS = c.appendCAS
	state, _, err := job.Backup(call, archivePolicy(e, p), manual)
	if err != nil || state.Last.IsZero() || !state.Last.After(p.Previous) || !c.current(call, "captured") || !q.window.pinned(adapter) {
		return s.Err
	}
	return c.finish(call, job, signer, state.Last)
}

func ArchiveRestoreBinding(p mac.Policy, id, target string) (string, error) {
	raw, err := json.Marshal([]any{"UltraTel/H3/isolated-restore/v1", p, id, target})
	if err != nil {
		return "", s.Err
	}
	digest := sha256.Sum256(raw)
	return hex.EncodeToString(digest[:]), nil
}

// Restore never participates in the queue's capture or signing transitions.
// The isolated target still owns independent readback, quarantine and audit.
func (q *PairedArchive) Restore(ctx context.Context, p mac.Policy, peer ArchivePeer, job ArchiveJob, target ArchiveRestore) (plan s.Plan, err error) {
	defer func() {
		if recover() != nil {
			plan, err = s.Plan{}, s.Err
		}
	}()
	var none s.Plan
	peer, err = q.detach(peer)
	if err != nil {
		return none, s.Err
	}
	if !q.live(ctx) || !archiveJobNil(job.Authority) || job.History != nil || job.AppendCAS != nil || job.Source != nil ||
		job.AllowRestore == nil || p.Zone != q.pins.Environment || p.Every <= 0 || p.Retention <= 0 ||
		peer.Grant.Action != "restore" || target.ID != peer.Grant.Snapshot || target.Target != peer.Grant.Target ||
		target.Target == p.Zone || target.Current == nil || target.ReadBack == nil || target.Quarantine == nil {
		return none, s.Err
	}
	q, call, done, err := q.scoped(ctx, &peer, &job)
	if err != nil {
		return none, s.Err
	}
	defer done()
	binding, err := ArchiveRestoreBinding(p, target.ID, target.Target)
	if err != nil || peer.Grant.Binding != binding || !archiveText(target.ID) || !archiveText(target.Target) ||
		!target.Current(call, p.Zone, target.Target) || !q.live(call) {
		return none, s.Err
	}
	proof, err := q.ReadProof(call, p.Zone, target.ID)
	if err != nil {
		return none, s.Err
	}
	admission, _, err := peer.admit(call, binding, proof.Final.Event.ID, &job, q.window)
	if err != nil {
		return none, s.Err
	}
	call, adapter := admission.ctx, admission.adapter
	if !q.live(call) || !q.window.admitted(adapter) {
		return none, s.Err
	}
	// Restore never holds a capture pin. Wrap each handoff to the isolated
	// target in a fresh adapter check, including after the audit callback.
	isolation := target.Current
	current := func(ctx context.Context, zone, dst string) bool {
		return zone == p.Zone && dst == target.Target && q.window.active() &&
			isolation(ctx, zone, dst) && q.live(ctx) && q.window.admitted(adapter)
	}
	allow := job.AllowRestore
	job.AllowRestore = func(ctx context.Context, policy mac.Policy, id, dst string) error {
		if !current(ctx, policy.Zone, dst) || allow(ctx, policy, id, dst) != nil || !current(ctx, policy.Zone, dst) {
			return s.Err
		}
		return nil
	}
	read := func(ctx context.Context, zone, dst string) (s.Manifest, []s.Item, error) {
		if !current(ctx, zone, dst) {
			return s.Manifest{}, nil, s.Err
		}
		m, items, err := target.ReadBack(ctx, zone, dst)
		if err != nil {
			return s.Manifest{}, nil, s.Err
		}
		m.Items, items = slices.Clone(m.Items), slices.Clone(items)
		if !current(ctx, zone, dst) {
			return s.Manifest{}, nil, s.Err
		}
		return m, items, nil
	}
	quarantine := func(ctx context.Context, dst string, plan s.Plan) error {
		if !current(ctx, p.Zone, dst) || target.Quarantine(ctx, dst, plan) != nil || !current(ctx, p.Zone, dst) {
			return s.Err
		}
		return nil
	}
	job.History = q.History
	plan, err = job.Restore(call, p, target.ID, target.Target, current, read, quarantine)
	if err != nil || !plan.Quarantined || plan.Snapshot != target.ID || !current(call, p.Zone, target.Target) {
		return none, s.Err
	}
	return plan, nil
}
