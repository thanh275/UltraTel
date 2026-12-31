package control

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"strconv"

	"ultratel.local/chat/internal/devices"
	"ultratel.local/chat/internal/identity"
	"ultratel.local/chat/internal/notify"
)

const PINNoticeDDL = `CREATE TABLE authority.pin_delivered(
 environment text NOT NULL,delivery_id text NOT NULL,
 delivered_at timestamptz,
 PRIMARY KEY(environment,delivery_id),
 FOREIGN KEY(environment,delivery_id) REFERENCES authority.pin_delivery
);
REVOKE ALL ON TABLE authority.pin_delivered FROM PUBLIC;`

// SQLPINNotices resolves one delivery ID. Broker must independently
// authenticate this exact recipient, hold a synchronous revocation fence
// until release and deduplicate SendOnce by original event ID and session.
type SQLPINNotices struct {
	DB     *sql.DB
	Vault  devices.RegistryVault
	Open   func(context.Context, []byte, []byte) ([]byte, error)
	Broker func(context.Context, string, string, devices.Ticket) (notify.Channel, func(), error)
}
type pinNoticeTurn struct {
	source          SQLPINNotices
	delivery, event string
}

// Dispatch consumes one delivery, never a fan-out reconstructed from the
// current device list. Multiple original sessions may share one event ID.
func (s SQLPINNotices) Dispatch(ctx context.Context, delivery string) error {
	if missingPINValue(ctx) || ctx.Err() != nil || s.DB == nil || s.Open == nil || s.Broker == nil ||
		!pinReference.MatchString(s.Vault.Environment) || !pinEventID.MatchString(delivery) {
		return identity.Unavailable
	}
	var event string
	if s.DB.QueryRowContext(ctx, `SELECT event_id FROM authority.pin_delivery WHERE environment=$1 AND delivery_id=$2`, s.Vault.Environment, delivery).Scan(&event) != nil || !pinEventID.MatchString(event) {
		return identity.Denied
	}
	return DeliverPINNotice(ctx, pinNoticeTurn{s, delivery, event}, event)
}

func (s SQLPINNotices) decode(ctx context.Context, scope []string, sealed []byte, out any) error {
	if len(sealed) == 0 || len(sealed) > 131072 {
		return identity.Unavailable
	}
	aad, err := json.Marshal(scope)
	if err != nil {
		return identity.Unavailable
	}
	raw, err := s.Open(ctx, aad, sealed)
	defer clear(raw)
	if err != nil || len(raw) > 65536 || json.Unmarshal(raw, out) != nil || ctx.Err() != nil {
		return identity.Unavailable
	}
	check, err := json.Marshal(out)
	defer clear(check)
	if err != nil || !bytes.Equal(raw, check) {
		return identity.Denied
	}
	return nil
}

func (t pinNoticeTurn) WithPINNotice(ctx context.Context, id string, send func(PINNoticeDelivery) error) error {
	if missingPINValue(ctx) || ctx.Err() != nil || send == nil || id != t.event {
		return identity.Denied
	}
	s := t.source
	env := s.Vault.Environment
	tx, err := s.DB.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return identity.Unavailable
	}
	defer tx.Rollback()
	// Claim only this committed ordinal. An error or ambiguous broker result
	// rolls back the marker and releases the claim. No process mutex spans I/O.
	const q = `SELECT e.claim_id,d.ordinal,d.sealed,e.sealed FROM authority.pin_delivery d
 JOIN authority.pin_event e USING(environment,event_id)
 JOIN authority.entry_claim a ON a.environment=e.environment AND a.claim_id=e.claim_id
 WHERE d.environment=$1 AND d.delivery_id=$2 AND d.event_id=$3
 AND a.action='unlock' AND a.finalized_at IS NOT NULL AND NOT a.denied
 AND NOT EXISTS(SELECT FROM authority.pin_delivered f WHERE f.environment=d.environment AND f.delivery_id=d.delivery_id)
 FOR UPDATE OF d NOWAIT`
	var claim string
	var ordinal int
	var sealed, event []byte
	if tx.QueryRowContext(ctx, q, env, t.delivery, id).Scan(&claim, &ordinal, &sealed, &event) != nil || ordinal < 0 || !pinReference.MatchString(claim) {
		return identity.Unavailable
	}
	// The unique, uncommitted reservation also fences a stale serializable
	// snapshot obtained just before another worker committed its delivery.
	if err := pinInsert(ctx, tx, `INSERT INTO authority.pin_delivered(environment,delivery_id) VALUES($1,$2) ON CONFLICT DO NOTHING`, env, t.delivery); err != nil {
		return err
	}
	var item pinRecipientRecord
	var original pinEventRecord
	if err := s.decode(ctx, []string{"authority.pin_event.v1", env, claim, id}, event, &original); err != nil {
		return err
	}
	if err := s.decode(ctx, []string{"authority.pin_delivery.v1", env, claim, id, t.delivery, strconv.Itoa(ordinal)}, sealed, &item); err != nil {
		return err
	}
	e, to := item.Envelope, item.Ticket
	if original.Count <= ordinal || original.Planned != e.Event || e.ID != id || e.Session != to.Session || !original.Scope.Valid() ||
		original.Scope.Device != e.Event.Target || original.Scope.Account != to.Scope.Account || original.Scope.Generation != to.Scope.Generation ||
		original.Scope.PinEpoch != to.Scope.PinEpoch || !to.Scope.Valid() || to.Scope.Device == e.Event.Target {
		return identity.Stale
	}
	reg, _, err := s.Vault.Load(ctx, tx, to.Scope)
	if err != nil || !reg.Current(to) || reg.Machines[to.Scope.Device].Remote {
		return identity.Denied
	}
	channel, release, err := s.Broker(ctx, env, id, to)
	if release != nil {
		defer release()
	}
	if err != nil || release == nil || missingPINValue(channel) || ctx.Err() != nil {
		return identity.Unavailable
	}
	now, err := s.Vault.CheckTicket(ctx, tx, reg, to)
	if err != nil {
		return err
	}
	delivery := PINNoticeDelivery{Registry: reg, At: now, Sink: channel}
	switch e.Event.Kind {
	case "wrong_pin":
		alert, err := notify.RestorePINAlert(e, to)
		if err != nil {
			return err
		}
		delivery.Alert = &alert
	case "new_device":
		if e.Event.FailNo != 0 {
			return identity.Denied
		}
		delivery.Login = &LoginNotice{envelope: e, to: to}
	default:
		return identity.Denied
	}
	if err = send(delivery); err != nil {
		return err
	}
	if ctx.Err() != nil {
		return identity.Unavailable
	}
	if err = pinInsert(ctx, tx, `UPDATE authority.pin_delivered SET delivered_at=clock_timestamp() WHERE environment=$1 AND delivery_id=$2 AND delivered_at IS NULL`, env, t.delivery); err != nil {
		return err
	}
	if tx.Commit() != nil || ctx.Err() != nil {
		return identity.Unavailable
	}
	return nil
}
