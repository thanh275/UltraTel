package m5runtime

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"slices"
	"strconv"
	"time"

	"ultratel.local/chat/internal/admin"
	"ultratel.local/chat/internal/alerts"
	"ultratel.local/chat/internal/backup"
	"ultratel.local/chat/snapshot"
)

// The poller obtains a final signed receipt OUTSIDE the transaction, never a
// push acceptance or a client claim. Each signer has a separate trust domain.
// The authoritative receiver must atomically deduplicate its effect and receipt
// by environment + ID + recipient + generation and re-authorize at commit.
type ReceiptPins struct {
	Environment          string
	Control, Notice, Mac ed25519.PublicKey
}
type Final struct {
	Domain        string
	Event         admin.Event
	Outcome       string
	At            time.Time
	PayloadSHA256 string
}
type BackupCompletion = admin.BackupCompletion
type finalWorker struct {
	proof     Final
	completed *BackupCompletion
}

var _ admin.Worker = (*finalWorker)(nil)
var shortID = regexp.MustCompile(`^[0-9a-f]{32}$`)

func verifyRecord(key ed25519.PublicKey, record any, signature []byte) bool {
	if len(key) != ed25519.PublicKeySize || bytes.Equal(key, make([]byte, ed25519.PublicKeySize)) || len(signature) != ed25519.SignatureSize {
		return false
	}
	data, err := json.Marshal(record)
	return err == nil && ed25519.Verify(key, data, signature)
}
func payloadDigest(v any) (string, error) {
	p, err := json.Marshal(v)
	if err != nil {
		return "", unavailable
	}
	h := sha256.Sum256(p)
	return hex.EncodeToString(h[:]), nil
}
func routeReceipt(v admin.Event) string {
	if !label.MatchString(v.Environment) || !label.MatchString(v.Target) || v.Revision < 1 || v.Revision > 9007199254740991 || v.Created.IsZero() || (!shortID.MatchString(v.ID) && !(v.Topic == "backup.run" && digest.MatchString(v.ID))) {
		return ""
	}
	g := v.Recipient.Generation
	if v.Topic == "notice.one" || v.Topic == "notice.all" {
		if !label.MatchString(v.Recipient.ID) || !v.Recipient.Valid() || v.Topic == "notice.one" && v.Target != v.Recipient.ID || v.Topic == "notice.all" && v.Target != "system" {
			return ""
		}
		return "notice"
	}
	if v.Recipient.ID != "" {
		return ""
	}
	switch v.Topic {
	case "account.lock", "account.unlock", "account.revoke", "account.terminate", "quota.override", "quota.clear":
		if g == 0 {
			return ""
		}
		return "control"
	}
	if g != 0 {
		return ""
	}
	switch v.Topic {
	case "backup.run":
		if v.Target != "system" {
			return ""
		}
		return "backup"
	case "backup.schedule", "maintenance.set", "registration.set", "quota.default":
		if v.Target != "system" {
			return ""
		}
	case "group.lock", "group.unlock", "registration.approve", "registration.reject":
	case "release.set":
		if !slices.Contains([]string{"IP", "AN", "PA", "TA", "MC", "WN", "WB"}, v.Target) {
			return ""
		}
	case "ttl.set":
		if !slices.Contains([]string{"message", "image", "video", "file", "voice", "call"}, v.Target) {
			return ""
		}
	default:
		return ""
	}
	return "control"
}
func sameEvent(a, b admin.Event) bool {
	a.Created = a.Created.UTC()
	b.Created = b.Created.UTC()
	return a == b
}
func (w *finalWorker) ack(ctx context.Context, e admin.Event, route, payload string) (admin.Ack, error) {
	if ctx.Err() != nil || w == nil || w.proof.Domain != "UltraTel/D1/final/v1" || routeReceipt(e) != route || !sameEvent(e, w.proof.Event) || payload != w.proof.PayloadSHA256 || w.proof.At.After(time.Now()) || w.proof.At.Before(e.Created) || (w.proof.Outcome != "delivered" && w.proof.Outcome != "failed") {
		return admin.Ack{}, unavailable
	}
	return admin.Ack{Event: e, At: w.proof.At, Result: w.proof.Outcome}, nil
}
func (w *finalWorker) Control(ctx context.Context, e admin.Event) (admin.Ack, error) {
	return w.ack(ctx, e, "control", "")
}
func (w *finalWorker) Notice(ctx context.Context, e admin.Event, n alerts.Notice, text admin.Pair) (admin.Ack, error) {
	if n.All || n.Source != "admin" || n.To != e.Recipient || n.BodyRef != n.ID || !digest.MatchString(n.ID) {
		return admin.Ack{}, unavailable
	}
	d, err := payloadDigest([]any{n, text})
	if err != nil {
		return admin.Ack{}, err
	}
	return w.ack(ctx, e, "notice", d)
}
func (w *finalWorker) Pull(ctx context.Context, e admin.Event, s admin.Schedule) (backup.Pin, snapshot.Receipt, error) {
	if ctx.Err() != nil || w == nil || w.completed == nil || routeReceipt(e) != "backup" || !sameEvent(e, w.proof.Event) {
		return backup.Pin{}, snapshot.Receipt{}, unavailable
	}
	b := w.completed
	if b.Schedule.EveryHours != s.EveryHours || b.Schedule.KeepDays != s.KeepDays || !s.Previous.Equal(b.Schedule.Previous) {
		return backup.Pin{}, snapshot.Receipt{}, unavailable
	}
	return b.Pin, b.Receipt, nil
}

// A final report can settle only the keyed outbox row. Without matching
// evidence this adapter never asserts delivery. Service.Deliver owns
// the row lock, terminal status, re-check of the recipient and audit record.
// A now-inactive recipient can transition to failed in Service.notify even
// before Worker.Notice. Reconcile the DB after any ambiguous result.
func Settle(ctx context.Context, s admin.Service, pins ReceiptPins, f Final, signature []byte, completion *BackupCompletion) error {
	e := f.Event
	route := routeReceipt(e)
	if ctx.Err() != nil || route == "" || s.Trust == nil || pins.Environment != s.Environment || e.Environment != pins.Environment || f.Domain != "UltraTel/D1/final/v1" || f.At.Before(e.Created) || f.At.After(time.Now()) || bytes.Equal(pins.Control, pins.Mac) || bytes.Equal(pins.Control, pins.Notice) || bytes.Equal(pins.Mac, pins.Notice) {
		return unavailable
	}
	if len(pins.Control) != ed25519.PublicKeySize || len(pins.Mac) != ed25519.PublicKeySize || len(pins.Notice) != ed25519.PublicKeySize {
		return unavailable
	}
	key := pins.Control
	switch route {
	case "backup":
		key = pins.Mac
	case "notice":
		key = pins.Notice
	}
	if !verifyRecord(key, f, signature) {
		return unavailable
	}
	worker := &finalWorker{proof: f}
	var trust *CatalogTrust
	if route == "backup" {
		var good bool
		trust, good = s.Trust.(*CatalogTrust)
		if !good || !trust.WorkerValid(s.Environment) {
			return unavailable
		}
		if completion == nil || f.Outcome != "verified" || !completion.Receipt.At.Equal(f.At) || completion.Schedule.Previous.Location() != time.UTC || f.At.Nanosecond()%1000 != 0 || e.Created.Nanosecond()%1000 != 0 || completion.Pin.Manifest.At.Nanosecond()%1000 != 0 {
			return unavailable
		}
		b := *completion
		manifest, err := backup.Seal(b.Pin)
		if err != nil {
			return unavailable
		}
		b.Pin.Manifest = manifest
		d, err := payloadDigest(b)
		if err != nil || d != f.PayloadSHA256 {
			return unavailable
		}
		worker.completed = &b
	} else if completion != nil || f.Outcome != "delivered" && f.Outcome != "failed" || route == "notice" && !digest.MatchString(f.PayloadSHA256) || route == "control" && f.PayloadSHA256 != "" {
		return unavailable
	}
	if CheckDB(ctx, s, true) != nil {
		return unavailable
	}
	if route == "backup" && !trust.WorkerValid(s.Environment) {
		return unavailable
	}
	if err := s.Deliver(ctx, e.ID, e.Recipient.ID, e.Recipient.Generation, worker); err != nil {
		return unavailable
	}
	// An existing terminal row skips Pull. Match its committed evidence too.
	if worker.completed != nil {
		return confirmBackup(ctx, s, f, *worker.completed)
	}
	// Even an idempotent call has to see the expected target, revision and status.
	var ok bool
	const verify = `SELECT topic=$4 AND target=$5 AND revision=$6 AND created=$7 AND status=$8
 FROM d1.outbox WHERE id=$1 AND recipient=$2 AND generation=$3
 AND EXISTS(SELECT FROM d1.control WHERE singleton AND environment=$9)`
	if s.DB.QueryRowContext(ctx, verify, e.ID, e.Recipient.ID, e.Recipient.Generation, e.Topic, e.Target, e.Revision, e.Created, f.Outcome, s.Environment).Scan(&ok) != nil || !ok {
		return unavailable
	}
	return nil
}

// One post-commit snapshot. A lost response is retriable with the original
// signed completion. Legacy rows lacking a binding require separate review.
func confirmBackup(ctx context.Context, s admin.Service, f Final, b BackupCompletion) error {
	e := f.Event
	r := b.Receipt
	m := b.Pin.Manifest
	if r.Environment != s.Environment || m.Environment != r.Environment || r.Snapshot != m.ID || r.Watermark != m.Ledger || r.Items != len(m.Items) || r.Bytes != m.Bytes || m.At.Before(e.Created) || r.At.Before(m.At) || !m.At.After(b.Schedule.Previous) {
		return unavailable
	}
	const q = `SELECT EXISTS(SELECT 1 FROM d1.outbox o JOIN d1.backups b ON b.job=o.id
 JOIN d1.control t ON t.singleton AND t.environment=$1 AND t.revision>=o.revision
 WHERE o.id=$2 AND o.topic='backup.run' AND o.target='system' AND o.recipient='' AND o.generation=0
 AND o.revision=$3 AND o.created=$4 AND o.status='verified' AND b.snapshot=$5
 AND b.captured=$6 AND b.completed=$7 AND b.high_water=$8::numeric AND b.bytes=$9 AND b.items=$10
 AND (SELECT count(a.id)=1 AND bool_and(a.binding=$11 AND a.actor='worker' AND a.action=o.topic
 AND a.target=o.target AND a.after_revision=o.revision AND a.before_revision=o.revision)
 FROM d1.audit a WHERE a.id=o.id AND a.outcome='verified'))`
	var ok bool
	if ctx.Err() != nil || s.DB.QueryRowContext(ctx, q, s.Environment, e.ID, e.Revision, e.Created, m.ID, m.At, r.At, strconv.FormatUint(r.Watermark, 10), r.Bytes, r.Items, f.PayloadSHA256).Scan(&ok) != nil || !ok {
		return unavailable
	}
	return nil
}
