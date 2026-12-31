package backup

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"hash"
	"io"
	"slices"
	"sync/atomic"
	"time"
	"unicode/utf8"

	s "ultratel.local/chat/snapshot"
)

// CaptureScope contains only immutable values. ExportSHA256 covers the
// canonical capture statement with At cleared. StatementSHA256 is added as
// soon as the database assigns At. Publication also binds the pinned verifier
// and the independent inventory's exact canonical row transcript.
type CaptureScope struct {
	Phase                                        string    // "prepare" before signing, "publish" for the signed export
	At                                           time.Time // zero only while obtaining the preparation timestamp
	Environment, Job, Snapshot, ExportSHA256     string
	StatementSHA256, ExportKeySHA256, RowsSHA256 string
	Count                                        int
}

// CaptureCurrent is provided independently by the trusted producer. It must
// match the authenticated export, phase, frozen transaction, and pinned key
// against its own admission and check synchronous revocation on each call.
// It must not derive trust from these arguments or complete the transaction.
type CaptureCurrent func(context.Context, *sql.Tx, CaptureScope) bool

func (p CaptureScope) valid() bool {
	if !archiveName.MatchString(p.Environment) || !archiveName.MatchString(p.Job) || !archiveID(p.Snapshot) || !archiveHash.MatchString(p.ExportSHA256) {
		return false
	}
	switch p.Phase {
	case "prepare":
		if p.ExportKeySHA256 != "" || p.RowsSHA256 != "" || p.Count != 0 {
			return false
		}
		return p.At.IsZero() && p.StatementSHA256 == "" || archiveTime(p.At) && archiveHash.MatchString(p.StatementSHA256)
	case "publish":
		return archiveTime(p.At) && archiveHash.MatchString(p.StatementSHA256) && archiveHash.MatchString(p.ExportKeySHA256) && archiveHash.MatchString(p.RowsSHA256) && p.Count >= 0
	}
	return false
}

func (p CaptureScope) live(ctx context.Context, tx *sql.Tx, current CaptureCurrent) bool {
	if peerNil(ctx) || tx == nil || current == nil {
		return false
	}
	done := ctx.Done()
	deadline, bounded := ctx.Deadline()
	return ctx.Err() == nil && archiveActive(done) && (!bounded || time.Now().Before(deadline)) &&
		current(ctx, tx, p) && archiveActive(done) && (!bounded || time.Now().Before(deadline))
}

func captureScope(zone string, statement CaptureStatement) (CaptureScope, error) {
	m := statement.Manifest
	if !archiveName.MatchString(zone) || m.Environment != zone || !archiveName.MatchString(statement.Job) ||
		!archiveID(m.ID) || statement.Domain != "UltraTel/H3/capture/v1" || !utf8.ValidString(m.Build) || !utf8.ValidString(m.Migration) {
		return CaptureScope{}, s.Err
	}
	for _, item := range m.Items {
		if !utf8.ValidString(item.ID) || !utf8.ValidString(item.Kind) || !archiveHash.MatchString(item.Digest) {
			return CaptureScope{}, s.Err
		}
	}
	statement.Manifest.At = time.Time{}
	raw, err := json.Marshal(statement)
	if err != nil || len(raw) > 16<<20 {
		return CaptureScope{}, s.Err
	}
	return CaptureScope{Phase: "prepare", Environment: zone, Job: statement.Job, Snapshot: m.ID, ExportSHA256: archiveDigest(raw)}, nil
}

// CaptureTime samples the locked producer clock under the same admission
// used for the signable statement or the exact signed publication.
func CaptureTime(ctx context.Context, tx *sql.Tx, scope CaptureScope, current CaptureCurrent) (time.Time, error) {
	var t time.Time
	if !scope.valid() || !scope.live(ctx, tx, current) ||
		tx.QueryRowContext(ctx, `SELECT clock_timestamp() WHERE NOT pg_is_in_recovery()`).Scan(&t) != nil ||
		!archiveTime(t.UTC()) || !scope.live(ctx, tx, current) {
		return time.Time{}, s.Err
	}
	return t.UTC(), nil
}

// JSON replaces malformed UTF-8. Reject lossy fields before signing or
// publishing so the bytes sent to the signer identify the exact export.
func archiveManifest(m s.Manifest, zone string) bool {
	if !archiveID(m.ID) || !archiveTime(m.At) || m.Validate(zone) != nil || !utf8.ValidString(m.Build) || !utf8.ValidString(m.Migration) {
		return false
	}
	for _, item := range m.Items {
		if !utf8.ValidString(item.ID) || !archiveHash.MatchString(item.Digest) {
			return false
		}
	}
	return true
}

// PrepareCapture assigns the source timestamp once, inside the frozen
// transaction, before its canonical bytes leave for independent signing.
// An already timestamped or signed manifest must bypass this constructor.
func PrepareCapture(ctx context.Context, tx *sql.Tx, zone, job string, m s.Manifest, current CaptureCurrent) (CaptureStatement, error) {
	if peerNil(ctx) || ctx.Err() != nil || tx == nil || current == nil || !m.At.IsZero() {
		return CaptureStatement{}, s.Err
	}
	m.Items = slices.Clone(m.Items)
	statement := CaptureStatement{Domain: "UltraTel/H3/capture/v1", Job: job, Manifest: m}
	scope, err := captureScope(zone, statement)
	if err != nil {
		return CaptureStatement{}, s.Err
	}
	at, err := CaptureTime(ctx, tx, scope, current)
	if err != nil {
		return CaptureStatement{}, s.Err
	}
	statement.Manifest.At = at
	if !archiveManifest(statement.Manifest, zone) {
		return CaptureStatement{}, s.Err
	}
	raw, err := json.Marshal(statement)
	if err != nil || len(raw) > 16<<20 {
		return CaptureStatement{}, s.Err
	}
	scope.At = at
	scope.StatementSHA256 = archiveDigest(raw)
	if !scope.valid() || !scope.live(ctx, tx, current) {
		return CaptureStatement{}, s.Err
	}
	return statement, nil
}

// Keep the same row constraints as ReconcileRestore at publication and
// at pinning. An attested count and digest cannot repair an unusable row.
func archiveRows(m s.Manifest) func(s.Row) bool {
	objects := make(map[string]bool)
	for _, item := range m.Items {
		if item.Kind == "object" {
			objects[item.ID] = true
		}
	}
	seen := make(map[string]bool)
	return func(v s.Row) bool {
		if v.ID == "" || seen[v.ID] || v.Account == "" || v.Generation == 0 || v.Seq == 0 || v.Seq > m.DBSeq ||
			v.Object != "" && !objects[v.Object] || !v.Expires.IsZero() && !archiveTime(v.Expires) {
			return false
		}
		for _, name := range []string{v.ID, v.Account, v.Room, v.Reference, v.Object, v.Kind} {
			if !utf8.ValidString(name) {
				return false
			}
		}
		switch v.Kind {
		case "message", "saved", "attachment", "membership", "draft":
			if v.Room == "" || v.Reference == "" || v.Kind == "attachment" && v.Object == "" {
				return false
			}
		case "session", "grant", "token", "attempt", "pending", "device", "route",
			"account", "profile", "contact", "call", "quota":
		default:
			return false
		}
		seen[v.ID] = true
		return true
	}
}

// PublishCapture receives an independently signed frozen export and streams
// its encrypted bytes. The exporter must supply one atomic publication tx and
// roll back on any error. The inventory witness is published independently
// from its own trusted count and hash of canonical JSON rows plus newlines.
func PublishCapture(ctx context.Context, tx *sql.Tx, zone string, key ed25519.PublicKey, statement CaptureStatement, signature []byte,
	inventory []s.Row, open func(context.Context, s.Item) (io.ReadCloser, error), current CaptureCurrent) error {
	if peerNil(ctx) || ctx.Err() != nil || tx == nil || current == nil || open == nil || len(key) != ed25519.PublicKeySize || bytes.Equal(key, make([]byte, ed25519.PublicKeySize)) {
		return s.Err
	}
	m := statement.Manifest
	m.Items = slices.Clone(m.Items)
	statement.Manifest = m
	if !archiveManifest(m, zone) {
		return s.Err
	}
	scope, err := captureScope(zone, statement)
	if err != nil {
		return s.Err
	}
	data, err := json.Marshal(statement)
	sig := bytes.Clone(signature)
	key = bytes.Clone(key)
	if err != nil || len(data) > 16<<20 || !ed25519.Verify(key, data, sig) {
		return s.Err
	}
	scope.Phase, scope.At = "publish", m.At
	scope.StatementSHA256 = archiveDigest(data)
	scope.ExportKeySHA256 = archiveDigest(key)

	// Freeze producer-owned metadata before the first authority callback. Hash
	// rows in the same order and encoding checked against the deletion witness.
	inventory = slices.Clone(inventory)
	valid := archiveRows(m)
	rows := sha256.New()
	for _, v := range inventory {
		if ctx.Err() != nil || !valid(v) {
			return s.Err
		}
		body, err := json.Marshal(v)
		if err != nil || len(body) > 65536 {
			return s.Err
		}
		rows.Write(body)
		rows.Write([]byte{'\n'})
	}
	scope.Count = len(inventory)
	scope.RowsSHA256 = hex.EncodeToString(rows.Sum(nil))
	live := func() bool { return scope.live(ctx, tx, current) }
	at, err := CaptureTime(ctx, tx, scope, current)
	if err != nil || at.Before(m.At) || !live() || !archiveChanged(tx.ExecContext(ctx,
		`INSERT INTO h3.capture(environment,snapshot,job,body,signature) VALUES($1,$2,$3,$4,$5)`, zone, m.ID, statement.Job, data, sig)) || !live() {
		return s.Err
	}
	for i, v := range inventory {
		raw, err := json.Marshal(v)
		if err != nil || !live() || !archiveChanged(tx.ExecContext(ctx,
			`INSERT INTO h3.inventory(environment,snapshot,ordinal,body) VALUES($1,$2,$3,$4)`, zone, m.ID, i, raw)) || !live() {
			return s.Err
		}
	}
	if publishArchiveItems(ctx, tx, m, open, live) != nil || !live() {
		return s.Err
	}
	return nil
}

// Clear the sole streaming buffer before successful publication is authorized.
// An exceptional exit must never cause a fresh authority callback.
func publishArchiveItems(ctx context.Context, tx *sql.Tx, m s.Manifest, open func(context.Context, s.Item) (io.ReadCloser, error), live func() bool) error {
	buf := make([]byte, 1<<20)
	defer clear(buf)
	for _, item := range m.Items {
		if !live() {
			return s.Err
		}
		// Keep just one reader open. Install cleanup before checking the
		// open result, authority or stream, even for a reader plus error.
		err := func() (err error) {
			reader, err := open(ctx, item)
			if peerNil(reader) {
				return s.Err
			}
			complete := false
			defer func() {
				if !complete {
					// Suppress only a secondary Close panic. The original
					// panic or Goexit continues unwinding unchanged.
					func() {
						defer func() { _ = recover() }()
						_ = reader.Close()
					}()
					return
				}
				if reader.Close() != nil {
					err = s.Err
				}
			}()
			if err != nil || !live() {
				err = s.Err
			} else {
				err = storeBlocks(ctx, tx, m, item, reader, buf, live)
			}
			complete = true
			return err
		}()
		if err != nil || !live() {
			return s.Err
		}
	}
	return nil
}

func storeBlocks(ctx context.Context, tx *sql.Tx, m s.Manifest, item s.Item, reader io.Reader, buf []byte, live func() bool) error {
	digest := sha256.New()
	remaining := item.Bytes
	for ordinal := int64(0); remaining > 0; ordinal++ {
		size := int(min(int64(len(buf)), remaining))
		// io.ReadFull discards a non-EOF error accompanying the final byte.
		// A capture must reject that partial failure, even for a full buffer.
		for used := 0; used < size; {
			if !live() {
				return s.Err
			}
			n, err := reader.Read(buf[used:size:size])
			if n < 1 || n > size-used {
				return s.Err
			}
			used += n
			if err != nil && (err != io.EOF || used != size || remaining != int64(size)) || !live() {
				return s.Err
			}
		}
		digest.Write(buf[:size])
		if !live() || !archiveChanged(tx.ExecContext(ctx, `INSERT INTO h3.chunk(environment,snapshot,item,ordinal,data) VALUES($1,$2,$3,$4,$5)`, m.Environment, m.ID, item.ID, ordinal, buf[:size])) || !live() {
			return s.Err
		}
		remaining -= int64(size)
	}
	if !live() {
		return s.Err
	}
	n, err := reader.Read(buf[:1:1])
	if n != 0 || err != io.EOF || hex.EncodeToString(digest.Sum(nil)) != item.Digest || !live() {
		return s.Err
	}
	return nil
}

// Verify the complete frozen byte inventory before setting any pin flag.
// A repeatable read transaction remains open through capture and history CAS.
func (a *ArchiveAdapter) measure(ctx context.Context, tx *sql.Tx, m s.Manifest) error {
	rows, err := tx.QueryContext(ctx, `SELECT item,ordinal,data FROM h3.chunk
 WHERE environment=$1 AND snapshot=$2 ORDER BY item COLLATE "C",ordinal`, m.Environment, m.ID)
	if err != nil {
		return s.Err
	}
	defer rows.Close()
	if !a.live() {
		return s.Err
	}
	remaining := make(map[string]s.Item, len(m.Items))
	for _, item := range m.Items {
		remaining[item.ID] = item
	}
	var current s.Item
	var count, ordinal int64
	digest := sha256.New()
	finish := func() bool {
		return current.ID == "" || count == current.Bytes && hex.EncodeToString(digest.Sum(nil)) == current.Digest
	}
	for rows.Next() {
		var id string
		var position int64
		var data []byte
		if rows.Scan(&id, &position, &data) != nil || id == "" || len(data) == 0 || len(data) > 1<<20 || !a.live() {
			return s.Err
		}
		if current.ID != id {
			if !finish() {
				return s.Err
			}
			current = remaining[id]
			if current.ID != id {
				return s.Err
			}
			delete(remaining, id)
			count, ordinal = 0, 0
			digest.Reset()
		}
		if ordinal != position || int64(len(data)) > current.Bytes-count {
			return s.Err
		}
		digest.Write(data)
		count += int64(len(data))
		ordinal++
	}
	if rows.Err() != nil || rows.Close() != nil || !finish() || len(remaining) != 0 || !a.live() {
		return s.Err
	}
	return nil
}

func (a *ArchiveAdapter) Pin(zone string) (Pin, func(), error) {
	var tx *sql.Tx
	var cancel, finish context.CancelFunc
	// Failure during setup and release share the same ordered teardown.
	// Separate defers keep rollback and lifetime cancellation independent,
	// including when cancelling the reader view or rolling back panics.
	cleanup := func() (rollbackErr error) {
		if finish != nil {
			defer finish()
		}
		if tx != nil {
			defer func() { rollbackErr = tx.Rollback() }()
		}
		if cancel != nil {
			cancel()
		}
		return nil
	}
	keep := false
	defer func() {
		if !keep {
			a.invalidateEvidence()
			_ = cleanup()
		}
	}()
	if !a.live() || a.grant.Action != "capture" || zone != a.stores.Zone ||
		!a.stage.CompareAndSwap(archiveReady, archiveOpening) {
		return Pin{}, nil, s.Err
	}
	lifetime, finish := context.WithDeadline(a.ctx, a.deadline)
	tx, err := archiveView(lifetime, a.stores.Primary)
	if err != nil {
		return Pin{}, nil, s.Err
	}
	m, raw, err := a.manifest(lifetime, tx)
	if err != nil {
		return Pin{}, nil, s.Err
	}
	if _, _, err = a.inventory(lifetime, tx, m, raw, false); err != nil || a.measure(lifetime, tx, m) != nil {
		return Pin{}, nil, s.Err
	}
	latest, err := a.Head(zone)
	if err != nil || latest < m.Ledger || !a.live() {
		return Pin{}, nil, s.Err
	}
	p := Pin{Manifest: m, Environment: zone, Database: true, Objects: true, Config: true, Ledger: true, PinnedAt: m.DBSeq}
	if _, err = Seal(p); err != nil {
		return Pin{}, nil, s.Err
	}
	frozen := p
	frozen.Manifest.Items = slices.Clone(m.Items)
	// Cancel reader queries before rollback without cancelling the transaction
	// itself. A normal release must distinguish rollback from an expired tx.
	view, cancel := context.WithCancel(lifetime)
	viewDone := view.Done()
	release := func() {
		// Only the owner of the pinned -> releasing transition closes the
		// view. Do not hold the mutex (or a Once lock) over callbacks or SQL.
		a.mu.Lock()
		if a.stage.Load() != archivePinned || a.pin != tx {
			a.mu.Unlock()
			return
		}
		released := false
		defer func() {
			if !released {
				a.invalidateEvidence()
			}
		}()
		a.stage.Store(archiveReleasing)
		a.pin, a.view, a.viewDone = nil, nil, nil
		// Each registration either wins before its gate closes or observes
		// the sentinel. A count that was nonzero here cannot be repaired by
		// a later Close or by an abort that finishes during rollback.
		noProbes := a.probes.CompareAndSwap(0, -1)
		noReaders := a.readers.CompareAndSwap(0, -1)
		clean := noProbes && noReaders && a.inScope() && archiveActive(viewDone)
		if !clean {
			a.failed.Store(true)
		}
		a.mu.Unlock()
		released = cleanup() == nil && clean && a.live() && a.admissionsClosed() && a.inScope() &&
			a.stage.CompareAndSwap(archiveReleasing, archiveReleased)
	}
	// No external callback between authorization and publishing the pin.
	if !a.live() || !a.mu.TryLock() {
		return Pin{}, nil, s.Err
	}
	a.pin, a.sealed, a.view, a.viewDone = tx, frozen, view, viewDone
	if !a.stage.CompareAndSwap(archiveOpening, archivePinned) || !a.handoff(archivePinned, tx) {
		a.stage.Store(archiveFailed)
		a.pin, a.view, a.viewDone = nil, nil, nil
		a.mu.Unlock()
		return Pin{}, nil, s.Err
	}
	keep = true
	a.mu.Unlock()
	return p, release, nil
}

// Reserve the pinned phase before argument checks, lock attempts or callbacks.
// A successful reservation stays counted until handoff (probe), Close (reader)
// or failure. All abort paths latch failure before dropping that count.
func (a *ArchiveAdapter) reserve(counter *atomic.Int64) bool {
	for {
		n := counter.Load()
		if n < 0 {
			return false
		}
		if n >= 1<<30 {
			a.failed.Store(true)
			return false
		}
		if counter.CompareAndSwap(n, n+1) {
			return true
		}
	}
}

func (a *ArchiveAdapter) admissionsClosed() bool {
	return a.probes.Load() == -1 && a.readers.Load() == -1
}

// Under mu, check only local state and cached cancellation channels.
// Every data handoff also requires fresh authority before taking mu.
func (a *ArchiveAdapter) handoff(stage uint32, tx *sql.Tx) bool {
	if !a.inScope() || a.stage.Load() != stage || a.pin != tx {
		return false
	}
	if stage == archiveReleased {
		return tx == nil && a.view == nil && a.viewDone == nil && a.admissionsClosed()
	}
	return stage == archivePinned && tx != nil && a.view != nil &&
		a.viewDone != nil && archiveActive(a.viewDone)
}

// Detached evidence is available only from a live view or a clean release.
// A failed probe or a partially consumed source cannot be healed by rollback.
func (a *ArchiveAdapter) Pinned() (Pin, error) {
	var probe archiveProbe
	defer probe.leave()
	if !probe.enter(a, true) || !a.live() || a.stage.Load() != probe.stage {
		return Pin{}, s.Err
	}
	if probe.stage == archivePinned {
		var valid bool
		if probe.tx.QueryRowContext(probe.view, `SELECT true`).Scan(&valid) != nil || !valid {
			return Pin{}, s.Err
		}
	}
	p := probe.sealed
	p.Manifest.Items = slices.Clone(p.Manifest.Items)
	if !a.live() || !a.mu.TryLock() {
		return Pin{}, s.Err
	}
	defer a.mu.Unlock()
	if !probe.commit() {
		return Pin{}, s.Err
	}
	return p, nil
}

const (
	blockIdle uint32 = iota
	blockBusy
	blockPublishing
	blockInterrupted
	blockClosed
)

type blockReader struct {
	state                  atomic.Uint32
	source                 *ArchiveAdapter
	tx                     *sql.Tx
	ctx                    context.Context
	request                context.Context
	requestDone, queryDone <-chan struct{}
	deadline               time.Time
	cancel                 context.CancelFunc
	stop                   func() bool
	item                   s.Item
	next, remaining        int64
	buf                    []byte
	sum                    hash.Hash
}

// Keep a failed live pin releasable. Its owner still has to cancel the
// view and roll back. No other phase can hand off evidence after failure.
func (a *ArchiveAdapter) invalidateEvidence() {
	if a == nil || a.self != a {
		return
	}
	a.failed.Store(true)
	for {
		stage := a.stage.Load()
		if stage == archivePinned || stage == archiveFailed || a.stage.CompareAndSwap(stage, archiveFailed) {
			return
		}
	}
}

// Source serves the exact measured item in this view. Both the request and
// the pin lifetime cancel its SQL reads, including an in-flight driver wait.
func (a *ArchiveAdapter) Source(ctx context.Context, zone, id string, item s.Item) (io.ReadCloser, error) {
	if a == nil || a.self != a {
		return nil, s.Err
	}
	stage := a.stage.Load()
	if stage != archivePinned {
		a.invalidateEvidence()
		return nil, s.Err
	}
	// Even an invalid request or a contended first lock must invalidate
	// this pin. A successful handoff transfers the reservation to b.
	reserved, delivered := false, false
	var cancel context.CancelFunc
	var stop func() bool
	defer func() {
		if !delivered {
			a.invalidateEvidence()
			if reserved {
				defer a.readers.Add(-1)
			}
			if cancel != nil {
				defer cancel()
			}
			if stop != nil {
				stop()
			}
		}
	}()
	reserved = a.reserve(&a.readers)
	if !reserved || peerNil(ctx) || zone != a.stores.Zone || id != a.grant.Snapshot || !a.mu.TryLock() {
		return nil, s.Err
	}
	tx, view, viewDone := a.pin, a.view, a.viewDone
	valid := a.handoff(archivePinned, tx) && slices.Contains(a.sealed.Manifest.Items, item)
	a.mu.Unlock()
	if !valid || ctx.Err() != nil || !a.live() || !archiveActive(viewDone) {
		return nil, s.Err
	}
	// Obtain caller-controlled context values only after registration. Keep
	// the parent signal separate from the child: propagation can be delayed.
	requestDone := ctx.Done()
	deadline := a.deadline
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	query, cancelQuery := context.WithDeadline(ctx, deadline)
	cancel = cancelQuery
	stop = context.AfterFunc(view, cancel)
	b := &blockReader{source: a, tx: tx, ctx: query, request: ctx, cancel: cancel, stop: stop,
		requestDone: requestDone, queryDone: query.Done(), deadline: deadline,
		item: item, remaining: item.Bytes, sum: sha256.New()}
	if !b.live() || !a.mu.TryLock() {
		return nil, s.Err
	}
	delivered = a.handoff(archivePinned, tx) && b.active()
	a.mu.Unlock()
	if !delivered {
		return nil, s.Err
	}
	return b, nil
}

func (b *blockReader) requestActive() bool {
	return b.source.stage.Load() == archivePinned && archiveActive(b.requestDone) &&
		time.Now().Before(b.deadline)
}

func (b *blockReader) active() bool {
	return b.requestActive() && b.queryDone != nil && archiveActive(b.queryDone)
}

func (b *blockReader) live() bool {
	// After Current only nonblocking observations may precede the handoff.
	return b.active() && b.ctx.Err() == nil && b.request.Err() == nil &&
		b.active() && b.source.live() && b.active()
}

// The state transition records contention in the reader itself before either
// participant can complete successfully. Only the owner touches its buffers,
// removes the cancellation hook or decrements the adapter's reader count.
func (b *blockReader) enter() bool {
	if b == nil || b.source == nil {
		return false
	}
	for {
		switch b.state.Load() {
		case blockIdle:
			if b.state.CompareAndSwap(blockIdle, blockBusy) {
				return true
			}
		case blockBusy:
			if !b.state.CompareAndSwap(blockBusy, blockInterrupted) {
				continue
			}
			b.source.failed.Store(true)
			b.cancel()
			return false
		case blockPublishing:
			// The copy is committed. Record contention in the reader before
			// the owner can return to idle and a clean Close can slip past.
			if !b.state.CompareAndSwap(blockPublishing, blockInterrupted) {
				continue
			}
			b.source.failed.Store(true)
			return false
		case blockInterrupted:
			b.source.failed.Store(true)
			b.cancel() // Wake the owner if it is blocked in the driver.
			return false
		default:
			// The close owner already accounted for this reader. A late
			// Read or a repeated Close must invalidate even detached evidence
			// without tearing down the same transaction or reservation twice.
			b.source.invalidateEvidence()
			return false
		}
	}
}

func (b *blockReader) finish(ok bool) bool {
	a := b.source
	// enter names a single cleanup owner. An exceptional observer or
	// cancellation hook must still close and relinquish exactly one slot.
	published := false
	defer func() {
		if !published {
			a.invalidateEvidence()
			b.state.Store(blockClosed)
			a.readers.Add(-1)
		}
	}()
	if !ok {
		a.failed.Store(true)
	}
	clear(b.buf)
	b.buf = nil
	func() { defer b.cancel(); b.stop() }()

	// Cleanup can itself wait on context hooks. Keep the reader registered
	// through cleanup and reauthorize close against the original request,
	// since we have intentionally cancelled the query child.
	if ok && b.state.Load() == blockBusy && b.requestActive() && b.request.Err() == nil &&
		b.requestActive() && a.live() && a.mu.TryLock() {
		if a.handoff(archivePinned, b.tx) && b.requestActive() &&
			b.state.CompareAndSwap(blockBusy, blockClosed) {
			published = true
			a.readers.Add(-1)
			a.mu.Unlock()
			return true
		}
		a.mu.Unlock()
	}
	return false
}

func (b *blockReader) Read(dst []byte) (int, error) {
	if !b.enter() {
		return 0, s.Err
	}
	published := false
	defer func() {
		if !published || !b.state.CompareAndSwap(blockPublishing, blockIdle) {
			b.finish(false)
		}
	}()
	if !b.live() {
		return 0, s.Err
	}
	a := b.source
	var size int
	var result error
	switch {
	case len(dst) == 0:
		// Empty reads still require an authorized handoff.
	case b.remaining == 0:
		if hex.EncodeToString(b.sum.Sum(nil)) != b.item.Digest {
			return 0, s.Err
		}
		result = io.EOF
	default:
		if len(b.buf) == 0 {
			err := b.tx.QueryRowContext(b.ctx, `SELECT data FROM h3.chunk WHERE environment=$1 AND snapshot=$2 AND item=$3 AND ordinal=$4`,
				a.stores.Zone, a.grant.Snapshot, b.item.ID, b.next).Scan(&b.buf)
			if err != nil || len(b.buf) == 0 || len(b.buf) > 1<<20 || int64(len(b.buf)) > b.remaining {
				return 0, s.Err
			}
			b.next++
		}
		size = min(len(dst), len(b.buf))
		b.sum.Write(b.buf[:size])
	}
	// SQL, hashing and the final digest observation precede Current. Neither
	// bytes nor an EOF confirmation can escape an interrupted handoff.
	if !b.live() || !a.mu.TryLock() {
		return 0, s.Err
	}
	if !a.handoff(archivePinned, b.tx) || !b.active() || !b.state.CompareAndSwap(blockBusy, blockPublishing) {
		a.mu.Unlock()
		return 0, s.Err
	}
	published = true
	n := copy(dst, b.buf[:size])
	a.mu.Unlock()
	clear(b.buf[:n])
	b.buf = b.buf[n:]
	b.remaining -= int64(n)
	return n, result
}

func (b *blockReader) Close() (err error) {
	if !b.enter() {
		return s.Err
	}
	ok := false
	defer func() {
		if !b.finish(ok) {
			err = s.Err
		}
	}()
	ok = b.remaining == 0 && hex.EncodeToString(b.sum.Sum(nil)) == b.item.Digest && b.live()
	return nil
}
