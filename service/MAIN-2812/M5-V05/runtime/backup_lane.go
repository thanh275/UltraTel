package m5runtime

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"database/sql"

	"ultratel.local/chat/internal/admin"
)

// BackupLane is for the private supervisor only. No listener, app session,
// destination, object, transfer or signer is provided by this package.
// Provision a separate worker pool; do not pass a public or owner connection.
type BackupLane struct {
	db      *sql.DB
	catalog *CatalogTrust
	pins    ReceiptPins
}

func NewBackupLane(ctx context.Context, db *sql.DB, catalog *CatalogTrust, pins ReceiptPins) (*BackupLane, error) {
	if db == nil || ctx.Err() != nil || !catalog.WorkerValid(pins.Environment) {
		return nil, unavailable
	}
	for _, key := range []ed25519.PublicKey{pins.Control, pins.Notice, pins.Mac} {
		if len(key) != ed25519.PublicKeySize || bytes.Equal(key, make([]byte, ed25519.PublicKeySize)) {
			return nil, unavailable
		}
	}
	if bytes.Equal(pins.Control, pins.Notice) || bytes.Equal(pins.Control, pins.Mac) || bytes.Equal(pins.Notice, pins.Mac) {
		return nil, unavailable
	}
	pins.Control = bytes.Clone(pins.Control)
	pins.Notice = bytes.Clone(pins.Notice)
	pins.Mac = bytes.Clone(pins.Mac)
	lane := &BackupLane{db: db, catalog: catalog, pins: pins}
	if _, err := lane.service(ctx); err != nil {
		return nil, err
	}
	return lane, nil
}

// Add backup-specific preconditions to the existing private D1 guard. This
// cannot attest pool isolation, effective grants or external audit, which
// remain mandatory deployment gates. No runtime provisioning is performed.
func (l *BackupLane) service(ctx context.Context) (admin.Service, error) {
	if l == nil || l.db == nil || ctx.Err() != nil || !l.catalog.WorkerValid(l.pins.Environment) {
		return admin.Service{}, unavailable
	}
	s := admin.Service{DB: l.db, Environment: l.pins.Environment, Trust: l.catalog}
	if CheckDB(ctx, s, true) != nil {
		return admin.Service{}, unavailable
	}
	const query = `SELECT current_user=session_user
 AND has_table_privilege(current_user,'d1.outbox','INSERT')
 AND has_table_privilege(current_user,'d1.backups','SELECT')
 AND has_table_privilege(current_user,'d1.backups','INSERT')
 AND NOT has_any_column_privilege(current_user,'d1.backups','UPDATE')
 AND NOT has_table_privilege(current_user,'d1.backups','DELETE,TRUNCATE,TRIGGER')
 AND NOT has_table_privilege(current_user,'d1.outbox','DELETE,TRUNCATE,TRIGGER')
 AND NOT has_any_column_privilege(current_user,'d1.previews','INSERT,UPDATE')
 AND NOT has_any_column_privilege(current_user,'d1.accounts','INSERT,UPDATE,SELECT')
 AND NOT has_any_column_privilege(current_user,'d1.groups','INSERT,UPDATE,SELECT')
 AND NOT has_any_column_privilege(current_user,'d1.applications','INSERT,UPDATE,SELECT')
 AND NOT has_column_privilege(current_user,'d1.audit','reason','SELECT')
 AND NOT has_column_privilege(current_user,'d1.audit','change','SELECT')
 AND NOT EXISTS(SELECT FROM unnest(ARRAY['id','actor','action','target','before_revision','after_revision','outcome','binding']) AS col(n)
 WHERE NOT has_column_privilege(current_user,'d1.audit',col.n,'SELECT'))
 FROM d1.control WHERE singleton AND environment=$1`
	var ok bool
	if l.db.QueryRowContext(ctx, query, s.Environment).Scan(&ok) != nil || !ok || !l.catalog.WorkerValid(s.Environment) {
		return admin.Service{}, unavailable
	}
	return s, nil
}

// Called by a private scheduler. nil means Due finished, not that a job
// was added or a snapshot arrived. A manual job is selectable without Tick.
func (l *BackupLane) Tick(ctx context.Context) error {
	s, err := l.service(ctx)
	if err != nil {
		return err
	}
	return ScheduleBackup(ctx, s)
}

// Return only the pending job's metadata, never a handle to the database.
// The supervisor must authenticate the Mac separately before any handoff.
func (l *BackupLane) Pending(ctx context.Context) (admin.Event, admin.Schedule, bool, error) {
	s, err := l.service(ctx)
	if err != nil {
		return admin.Event{}, admin.Schedule{}, false, err
	}
	e, p, found, err := s.PendingBackup(ctx)
	if err != nil || ctx.Err() != nil || !l.catalog.WorkerValid(s.Environment) || (found && (routeReceipt(e) != "backup" || e.Environment != s.Environment)) {
		return admin.Event{}, admin.Schedule{}, false, unavailable
	}
	return e, p, found, nil
}

// No unsigned transition. Use the original completion on an ambiguous retry,
// never a new manifest chosen just because it has the same job ID.
func (l *BackupLane) Finish(ctx context.Context, f Final, signature []byte, b BackupCompletion) error {
	if l == nil || routeReceipt(f.Event) != "backup" || f.Event.Environment != l.pins.Environment || f.Outcome != "verified" || len(signature) != ed25519.SignatureSize || !digest.MatchString(f.PayloadSHA256) {
		return unavailable
	}
	s, err := l.service(ctx)
	if err != nil {
		return err
	}
	return Settle(ctx, s, l.pins, f, signature, &b)
}
