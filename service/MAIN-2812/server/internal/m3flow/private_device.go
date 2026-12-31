package m3flow

import (
	"context"
	"database/sql"
	"maps"
	"slices"
	"strings"
	"unicode/utf8"

	"ultratel.local/chat/internal/alerts"
	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/control"
	"ultratel.local/chat/internal/devices"
)

var _ DeviceRows = (*PrivateAccount)(nil)

func accountAction(a c.Actor, op string, x devices.Action) (control.DeviceChange, error) {
	if op == "" || len(op) > 512 || !utf8.ValidString(op) || !utf8.ValidString(x.Name) ||
		strings.ContainsRune(op, 0) || strings.ContainsRune(x.Name, 0) {
		return control.DeviceChange{}, c.Invalid
	}
	store := deviceActionStore{actor: a, action: x}
	if err := control.ApplySessionAction(&store, a.Ticket, x); err != nil {
		return control.DeviceChange{}, deviceActionError(err)
	}
	if !store.used || !store.change.Next.Authorize(a.Ticket, a.At) {
		return control.DeviceChange{}, c.Denied
	}
	return store.change, nil
}

func actionDigest(a c.Actor, op string, x devices.Action, next map[string]alerts.Target) []byte {
	return privateHash([]any{"private.device.v1", a.Ticket, op, x, a.At.UnixMicro(), next})
}

func (s *PrivateAccount) LockTargets(ctx context.Context, tx *sql.Tx, a c.Actor, op string, x devices.Action) (map[string]alerts.Target, error) {
	if s == nil {
		return nil, c.Unavailable
	}
	b := s.run.Load()
	registry, n, err := b.registry(ctx, tx, a, true)
	if err != nil {
		return nil, err
	}
	change, err := accountAction(a, op, x)
	if err != nil {
		return nil, err
	}
	current, err := accountTargets(ctx, tx, registry)
	if err != nil {
		return nil, err
	}
	prev, err := b.lockProjection(ctx, tx, a.Key(), n, registry, current)
	if err != nil {
		return nil, err
	}
	next, err := alerts.RetireTargets(current, change.Invalidations)
	if err != nil {
		return nil, err
	}
	k, t := a.Key(), a.Ticket
	const claim = `INSERT INTO authority.private_device_turn(environment,account_id,generation,operation_hash,
 device_id,device_epoch,ticket_hash,intent_hash,observed,locked,projection)
 SELECT 'staging',$1::text,$2::bigint,$3::bytea,$4::text,$5::bigint,$6::bytea,$7::bytea,$8::timestamptz,$9::bigint,$10::bigint
 WHERE current_setting('transaction_isolation')='serializable' AND NOT pg_is_in_recovery()
 ON CONFLICT DO NOTHING`
	if err = privateWrite(ctx, tx, claim, k.ID, k.Generation, privateHash(op), t.Scope.Device, t.Epoch, privateHash(t),
		actionDigest(a, op, x, next), a.At, n, prev); err != nil {
		return nil, err
	}
	if err = b.check(ctx, tx, a); err != nil {
		return nil, err
	}
	return current, nil
}

func stageAccountEvents(ctx context.Context, tx *sql.Tx, change control.DeviceChange) error {
	const event = `INSERT INTO authority.private_device_event(environment,ordinal,device_id,kind,revision,epoch,ended_ticket)
 VALUES('staging',$1,$2,$3,$4,$5,$6)`
	// Persist one fence per event/recipient, even for invalidations without
	// an eligible route. A missing registration must neither veto retirement
	// nor let a later registration inherit this event. GuardDevices projects
	// the successor only after SaveDevices returns. Use its exact new ticket.
	const dispatch = `INSERT INTO authority.private_device_dispatch
 (environment,ordinal,id,recipient,ticket_hash,recipient_revision,
  target_revision,handle_hash,installation_hash,issued_epoch,ticket_until)
 SELECT t.environment,$1::integer,$2::text,$3::text,$4::bytea,$5::bigint,w.revision,w.handle_hash,w.installation_hash,w.issued_epoch,w.valid_until
 FROM authority.private_device_turn t LEFT JOIN LATERAL (
   SELECT a.revision,sha256(convert_to(a.handle,'UTF8')) handle_hash,
    sha256(convert_to(k.installation,'UTF8')) installation_hash,d.issued_epoch,d.valid_until
   FROM authority.device d JOIN d1.accounts u ON (u.id,u.generation)=(d.account_id,d.generation)
   JOIN authority.known_installation k ON (k.environment,k.account_id,k.generation,k.device_id)=
    (d.environment,d.account_id,d.generation,d.device_id)
   JOIN m2.alert_targets a ON a.environment=d.environment AND a.platform=d.platform
    AND a.ticket_digest=$4 AND a.handle<>''
   WHERE (d.environment,d.account_id,d.generation,d.device_id)=(t.environment,t.account_id,t.generation,$3)
   AND d.issued_epoch=u.epoch AND u.status='active' AND NOT d.revoked AND d.session_digest IS NOT NULL
   AND d.valid_until>t.observed AND (d.blocked_until IS NULL OR d.blocked_until<=t.observed)
   AND (($6::text='renamed' AND NOT d.remote_locked AND d.device_epoch=$7::bigint AND d.revision=$5)
     OR ($6='released' AND d.remote_locked AND d.device_epoch=$7::bigint-1 AND d.revision=$5::bigint-1))
 ) w ON true WHERE t.environment='staging' AND t.turn=pg_current_xact_id() AND t.events IS NULL`
	next := change.Next
	ended := map[string]any{}
	for _, inv := range change.Invalidations {
		ended[inv.Ticket.Scope.Device] = privateHash(inv.Ticket)
	}
	for i, e := range change.Events {
		m := next.Machines[e.Target]
		if e != next.Event(e.Kind, e.Target) || m.ID != e.Target {
			return c.Stale
		}
		if err := privateWrite(ctx, tx, event, i, e.Target, e.Kind, e.Revision, m.Epoch, ended[e.Target]); err != nil {
			return err
		}
		recipients := []string{e.Target}
		if e.Kind == "renamed" {
			recipients = nil
			for _, id := range slices.Sorted(maps.Keys(next.Machines)) {
				if id != e.Target && !next.Machines[id].Remote && next.Current(accountTicket(next, id)) {
					recipients = append(recipients, id)
				}
			}
		}
		for _, id := range recipients {
			ref, err := c.NewEventID()
			if err != nil {
				return c.Unavailable
			}
			if err = privateWrite(ctx, tx, dispatch, i, "pd_"+ref, id, privateHash(accountTicket(next, id)), next.Machines[id].Revision, e.Kind, next.Machines[id].Epoch); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *PrivateAccount) SaveDevices(ctx context.Context, tx *sql.Tx, a c.Actor, op string, x devices.Action, change control.DeviceChange, next map[string]alerts.Target) (int64, error) {
	if s == nil || next == nil {
		return 0, c.Unavailable
	}
	b := s.run.Load()
	old, n, err := b.registry(ctx, tx, a, true)
	if err != nil {
		return 0, err
	}
	want, err := accountAction(a, op, x)
	if err != nil {
		return 0, err
	}
	if change.Next.Owner != want.Next.Owner || change.Next.EraseSet != want.Next.EraseSet ||
		!maps.Equal(change.Next.Machines, want.Next.Machines) || !slices.Equal(change.Events, want.Events) ||
		!slices.Equal(change.Invalidations, want.Invalidations) {
		return 0, c.Stale
	}
	// The caller has already revoked each affected M2 registration. Compare
	// with both that state and the predicted result bound before revocation.
	current, err := accountTargets(ctx, tx, old)
	if err != nil || !maps.Equal(current, next) {
		return 0, c.Stale
	}
	k, t := a.Key(), a.Ticket
	var prev uint64
	const staged = `SELECT projection FROM authority.private_device_turn
 WHERE environment='staging' AND turn=pg_current_xact_id() AND account_id=$1 AND generation=$2
 AND operation_hash=$3 AND device_id=$4 AND device_epoch=$5 AND ticket_hash=$6
 AND intent_hash=$7 AND observed=$8 AND locked=$9 AND events IS NULL FOR UPDATE`
	if tx.QueryRowContext(ctx, staged, k.ID, k.Generation, privateHash(op), t.Scope.Device, t.Epoch, privateHash(t),
		actionDigest(a, op, x, next), a.At, n).Scan(&prev) != nil {
		return 0, c.Stale
	}
	if err = b.Registry.Save(ctx, tx, t.Scope, n, want.Next.Copy()); err != nil {
		return 0, deviceActionError(err)
	}
	if err = b.saveProjection(ctx, tx, k, prev, n+1, current); err != nil {
		return 0, err
	}
	if err = saveAccountCount(ctx, tx, old, want.Next); err != nil {
		return 0, err
	}
	if err = stageAccountEvents(ctx, tx, want); err != nil {
		return 0, err
	}
	if err = b.check(ctx, tx, a); err != nil {
		return 0, err
	}
	if err = b.checkDeviceWrite(ctx, tx, a, n+1, want.Next, current); err != nil {
		return 0, err
	}
	const finish = `UPDATE authority.private_device_turn SET events=$1,invalidations=$2
 WHERE environment='staging' AND turn=pg_current_xact_id() AND events IS NULL AND invalidations IS NULL
 AND locked=$3 AND projection=$4`
	if err = privateWrite(ctx, tx, finish, len(want.Events), len(want.Invalidations), n, prev); err != nil {
		return 0, err
	}
	return 1, nil
}
