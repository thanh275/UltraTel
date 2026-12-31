// Internal orchestration only. No HTTP or device-facing methods.
package inbox

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"database/sql"
	"time"
	"ultratel.local/chat/internal/admin"
	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
	d "ultratel.local/chat/m5delivery"
	r "ultratel.local/chat/m5runtime"
)

type Pump struct {
	relay   NoticeRelay
	catalog *r.CatalogTrust
	control ControlReceiver
}

// A role that can stage cannot insert terminal receipts. A settlement role
// cannot stage an inbox event. Never reuse a public or interactive owner's DB.
// Deployment must additionally verify the physical cluster, D1 grant list,
// RLS, procedure permissions and role memberships for every pool connection.
func pumpIdentity(ctx context.Context, s admin.Service, settle bool) (string, string, error) {
	const q = `SELECT current_database(),current_user::text,
 current_user=session_user AND NOT (p.rolsuper OR p.rolbypassrls OR p.rolcreaterole)
 AND has_schema_privilege(current_user,'n1','USAGE')
 AND NOT has_schema_privilege(current_user,'n1','CREATE')
 AND has_schema_privilege(current_user,'authority','USAGE')=(NOT $2::boolean)
 AND NOT has_schema_privilege(current_user,'authority','CREATE')
 AND has_table_privilege(current_user,'d1.outbox','UPDATE')=$2::boolean
 AND has_table_privilege(current_user,'d1.outbox','SELECT')
 AND has_table_privilege(current_user,'d1.control','SELECT')
 AND NOT has_any_column_privilege(current_user,'d1.outbox','INSERT')
 AND NOT has_table_privilege(current_user,'d1.outbox','DELETE,TRUNCATE,TRIGGER')
 AND has_table_privilege(current_user,'d1.control','UPDATE')=$2::boolean
 AND has_table_privilege(current_user,'n1.inbox','SELECT')
 AND has_table_privilege(current_user,'n1.final_notice','SELECT')
 AND has_table_privilege(current_user,'n1.inbox','INSERT')=(NOT $2::boolean)
 AND has_table_privilege(current_user,'n1.final_notice','INSERT')=$2::boolean
 AND has_any_column_privilege(current_user,'n1.inbox','INSERT')=(NOT $2::boolean)
 AND has_any_column_privilege(current_user,'n1.final_notice','INSERT')=$2::boolean
 AND NOT has_table_privilege(current_user,'n1.inbox','DELETE,TRIGGER,TRUNCATE')
 AND NOT has_table_privilege(current_user,'n1.final_notice','DELETE,TRIGGER,TRUNCATE')
 AND NOT has_any_column_privilege(current_user,'n1.inbox','UPDATE,REFERENCES')
 AND NOT has_any_column_privilege(current_user,'n1.final_notice','UPDATE,REFERENCES')
 FROM pg_catalog.pg_roles p JOIN d1.control t ON t.singleton AND t.environment=$1 AND t.revision>0
 WHERE p.rolname=current_user`
	var db, role string
	var ok bool
	if s.DB == nil || s.Trust == nil || ctx.Err() != nil || s.DB.QueryRowContext(ctx, q, s.Environment, settle).Scan(&db, &role, &ok) != nil || !ok || db == "" || role == "" {
		return "", "", c.Unavailable
	}
	return db, role, nil
}

// Receivers must be provisioned outside the owner and public channels. Bind a
// fresh sessionStore inside DeliverBound only; never capture a device ticket.
func NewPump(ctx context.Context, reader, settlement *sql.DB, catalog *r.CatalogTrust, pins r.ReceiptPins, notices NoticeReceiver, controls ControlReceiver) (*Pump, error) {
	if ctx.Err() != nil || reader == nil || settlement == nil || reader == settlement || !catalog.WorkerValid(pins.Environment) || notices == nil || controls == nil || !token.MatchString(pins.Environment) {
		return nil, c.Denied
	}
	for _, key := range []ed25519.PublicKey{pins.Control, pins.Notice, pins.Mac} {
		if len(key) != ed25519.PublicKeySize || bytes.Equal(key, make([]byte, ed25519.PublicKeySize)) {
			return nil, c.Denied
		}
	}
	if bytes.Equal(pins.Control, pins.Notice) || bytes.Equal(pins.Control, pins.Mac) || bytes.Equal(pins.Mac, pins.Notice) {
		return nil, c.Denied
	}
	pins.Notice = bytes.Clone(pins.Notice)
	pins.Control = bytes.Clone(pins.Control)
	pins.Mac = bytes.Clone(pins.Mac)
	a := admin.Service{DB: reader, Trust: catalog, Environment: pins.Environment}
	b := admin.Service{DB: settlement, Trust: catalog, Environment: pins.Environment}
	sub, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	db, role, err := pumpIdentity(sub, a, false)
	if err != nil || r.CheckDB(sub, b, true) != nil {
		return nil, c.Unavailable
	}
	other, worker, err := pumpIdentity(sub, b, true)
	if err != nil || db != other || role == worker || sub.Err() != nil {
		return nil, c.Denied
	}
	return &Pump{catalog: catalog, relay: NoticeRelay{Reader: a, Settlement: b, Pins: pins, Receiver: notices}, control: controls}, nil
}

// A fresh authenticated wake can cause at most one attempt. An empty outcome
// is an empty queue. Neither a failed terminal nor an error is a delivery.
func (p *Pump) Wake(ctx context.Context, t devices.Ticket) (string, error) {
	if p == nil || !p.catalog.WorkerValid(p.relay.Pins.Environment) || ctx.Err() != nil {
		return "", c.Unavailable
	}
	return p.relay.DeliverBound(ctx, t)
}

func (p *Pump) Restrictions(ctx context.Context, after d.Page, limit int) (Batch, error) {
	if p == nil || !p.catalog.WorkerValid(p.relay.Pins.Environment) || ctx.Err() != nil {
		return Batch{}, c.Unavailable
	}
	return DrainRestrictions(ctx, p.relay.Settlement, p.relay.Pins, p.control, after, limit)
}

// Private, transient keyset position. Always restart at zero after the tail.
// No signed payloads, tickets, notification text or cursors on a client channel.
type FinalPage struct {
	environment, id string
	recipient       c.Key
}
type FinalBatch struct {
	Next                                 FinalPage
	Selected, Delivered, Failed, Pending int
}
type retryKey struct {
	id        string
	recipient c.Key
	outcome   string
}

// Select only terminal proofs already durably stored, never a staging row
// alone. Close rows before settlement, so no transaction spans two pools.
func (p *Pump) selectFinals(ctx context.Context, after FinalPage, limit int) ([]retryKey, error) {
	s := p.relay.Settlement
	if limit < 1 || limit > 64 || after != (FinalPage{}) && (after.environment != s.Environment || !actionID.MatchString(after.id) || !token.MatchString(after.recipient.ID) || !after.recipient.Valid()) {
		return nil, c.Invalid
	}
	const q = `SELECT f.id,f.recipient,f.generation,f.outcome
 FROM n1.final_notice f JOIN d1.outbox o USING(id,recipient,generation)
 JOIN n1.inbox i ON (i.environment,i.id,i.recipient,i.generation)=(f.environment,f.id,f.recipient,f.generation)
 WHERE f.environment=$1 AND o.status='queued' AND o.topic IN ('notice.one','notice.all')
 AND (o.topic,o.target,o.revision,o.created)=(i.topic,i.target,i.revision,i.created)
 AND (f.id COLLATE "C",f.recipient COLLATE "C",f.generation)>($2::text COLLATE "C",$3::text COLLATE "C",$4::bigint)
 ORDER BY f.id COLLATE "C",f.recipient COLLATE "C",f.generation LIMIT $5`
	rows, err := s.DB.QueryContext(ctx, q, s.Environment, after.id, after.recipient.ID, after.recipient.Generation, limit)
	if err != nil {
		return nil, c.Unavailable
	}
	defer rows.Close()
	var keys []retryKey
	for rows.Next() {
		var k retryKey
		if rows.Scan(&k.id, &k.recipient.ID, &k.recipient.Generation, &k.outcome) != nil || !actionID.MatchString(k.id) || !token.MatchString(k.recipient.ID) || !k.recipient.Valid() || (k.outcome != "delivered" && k.outcome != "failed") {
			return nil, c.Stale
		}
		keys = append(keys, k)
	}
	if rows.Err() != nil || rows.Close() != nil || ctx.Err() != nil {
		return nil, c.Unavailable
	}
	return keys, nil
}

// No receiver or signer invocation on this path. Never redeliver a stored proof.
func (p *Pump) reconcile(ctx context.Context, key retryKey) error {
	l := p.relay
	if RetryNotice(ctx, l.Settlement, l.Pins, key.id, key.recipient) != nil {
		return c.Unavailable
	}
	tx, err := l.Reader.DB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
	if err != nil {
		return c.Unavailable
	}
	defer tx.Rollback()
	z, err := readStage(ctx, tx, l.Reader.Environment, key.id, key.recipient)
	if err != nil || ctx.Err() != nil || tx.Commit() != nil {
		return c.Unavailable
	}
	state, err := l.confirmed(ctx, z, key.outcome)
	if err != nil || state != key.outcome || ctx.Err() != nil {
		return c.Unavailable
	}
	return nil
}

func (p *Pump) Recover(ctx context.Context, after FinalPage, limit int) (FinalBatch, error) {
	var b FinalBatch
	if p == nil || !p.catalog.WorkerValid(p.relay.Pins.Environment) || p.relay.Reader.DB == nil || ctx.Err() != nil || r.CheckDB(ctx, p.relay.Settlement, true) != nil {
		return b, c.Unavailable
	}
	keys, err := p.selectFinals(ctx, after, limit)
	if err != nil {
		return b, err
	}
	b.Selected = len(keys)
	b.Pending = b.Selected
	for _, k := range keys {
		if ctx.Err() != nil {
			return b, ctx.Err()
		}
		one, cancel := context.WithTimeout(ctx, 10*time.Second)
		err = p.reconcile(one, k)
		cancel()
		b.Next = FinalPage{p.relay.Settlement.Environment, k.id, k.recipient}
		if err != nil {
			continue
		}
		b.Pending--
		if k.outcome == "failed" {
			b.Failed++
		} else {
			b.Delivered++
		}
	}
	if len(keys) < limit {
		b.Next = FinalPage{}
	}
	if ctx.Err() != nil || b.Pending != 0 || b.Failed != 0 {
		return b, c.Unavailable
	}
	return b, nil
}
