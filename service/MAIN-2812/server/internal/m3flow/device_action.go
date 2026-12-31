package m3flow

import (
	"context"
	"database/sql"
	"reflect"
	"time"

	"ultratel.local/chat/internal/alerts"
	"ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/control"
	"ultratel.local/chat/internal/devices"
	"ultratel.local/chat/internal/identity"
)

// DeviceRows is single-use for one authenticated operation. LockRegistry must
// lock the owner's complete protected registry through commit in the supplied
// transaction and return its current state on each read. LockTargets must
// claim the unique operation bound to the actor and action, reject duplicates,
// and lock all target projections through commit. The registry must match
// the snapshot locked by LockRegistry.
// SaveDevices must CAS the locked state and persist the complete next registry,
// target projection (distinct from m2.alert_targets), event outbox, invalidations
// and dispatch fences, even for changes without invalidations. Return the final
// conditional write count. Use only the supplied context and transaction for
// all checks, reservations and writes. Never commit, retry, deliver or use the
// network. No method may mutate the supplied snapshots.
type DeviceRows interface {
	LockRegistry(ctx context.Context, tx *sql.Tx, actor chatcore.Actor) (devices.Registry, error)
	LockTargets(ctx context.Context, tx *sql.Tx, actor chatcore.Actor, operation string, action devices.Action) (map[string]alerts.Target, error)
	SaveDevices(ctx context.Context, tx *sql.Tx, actor chatcore.Actor, operation string, action devices.Action, change control.DeviceChange, next map[string]alerts.Target) (int64, error)
}

type deviceActionStore struct {
	actor  chatcore.Actor
	action devices.Action
	used   bool
	change control.DeviceChange
}

func (s *deviceActionStore) UpdateDevices(ticket devices.Ticket, action devices.Action, apply func(devices.Registry, time.Time) (control.DeviceChange, error)) error {
	if s == nil || s.used || apply == nil || ticket != s.actor.Ticket || action != s.action {
		return chatcore.Unavailable
	}
	s.used = true
	change, err := apply(s.actor.Registry.Copy(), s.actor.At)
	if err != nil {
		return err
	}
	s.change = change
	return nil
}

func deviceActionError(err error) error {
	switch err {
	case identity.Denied, chatcore.Denied:
		return chatcore.Denied
	case identity.Stale, chatcore.Stale:
		return chatcore.Stale
	case chatcore.Invalid:
		return chatcore.Invalid
	default:
		return chatcore.Unavailable
	}
}

func nilDeviceInput(input any) bool {
	v := reflect.ValueOf(input)
	switch v.Kind() {
	case reflect.Invalid:
		return true
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return v.IsNil()
	}
	return false
}

// changeDevice accepts only a ticket freshly authenticated by VerifyM2 and
// its authenticated operation and action. The full result is server-only.
func (api M2API) changeDevice(ctx context.Context, ticket devices.Ticket, operation string, action devices.Action, rows DeviceRows) (devices.Device, error) {
	var zero devices.Device
	if nilDeviceInput(ctx) || ctx.Err() != nil || api.DB == nil || nilDeviceInput(api.Authority) || nilDeviceInput(rows) {
		return zero, chatcore.Unavailable
	}
	if operation == "" || action.Target == "" {
		return zero, chatcore.Invalid
	}
	if !ticket.Scope.Valid() || ticket.Session == "" || ticket.Epoch == 0 {
		return zero, chatcore.Denied
	}
	tx, err := api.DB.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return zero, chatcore.Unavailable
	}
	defer tx.Rollback()
	environment := api.Authority.Environment()
	if environment == "" || ctx.Err() != nil {
		return zero, chatcore.Unavailable
	}
	actor, err := api.lockDeviceActor(ctx, tx, ticket, rows)
	if err != nil {
		return zero, deviceActionError(err)
	}
	if actor.Ticket != ticket || !validSession(actor) {
		return zero, chatcore.Denied
	}
	if ctx.Err() != nil {
		return zero, chatcore.Unavailable
	}
	actor.Registry = actor.Registry.Copy()
	store := &deviceActionStore{actor: actor, action: action}
	store.actor.Registry = actor.Registry.Copy()
	targets, err := rows.LockTargets(ctx, tx, actor, operation, action)
	if err != nil {
		return zero, deviceActionError(err)
	}
	if targets == nil || ctx.Err() != nil {
		return zero, chatcore.Unavailable
	}
	if err := control.ApplySessionAction(store, ticket, action); err != nil {
		return zero, deviceActionError(err)
	}
	change := store.change
	result, ok := change.Next.Machines[action.Target]
	if !ok || result.ID != action.Target || result.Revision == 0 {
		return zero, chatcore.Stale
	}
	if !change.Next.Authorize(ticket, actor.At) {
		return zero, chatcore.Denied
	}
	next, err := alerts.RetireTargets(targets, change.Invalidations)
	if err != nil {
		return zero, deviceActionError(err)
	}
	registrations := alerts.TargetRows{Ctx: ctx, Tx: tx, Environment: environment}
	for _, invalidation := range change.Invalidations {
		if err := registrations.Revoke(invalidation.Ticket); err != nil {
			return zero, deviceActionError(err)
		}
	}
	if ctx.Err() != nil {
		return zero, chatcore.Unavailable
	}
	n, err := rows.SaveDevices(ctx, tx, actor, operation, action, change, next)
	if err != nil {
		return zero, deviceActionError(err)
	}
	if n != 1 {
		return zero, chatcore.Stale
	}
	if ctx.Err() != nil {
		return zero, chatcore.Unavailable
	}
	fresh, err := api.lockDeviceActor(ctx, tx, ticket, rows)
	if err != nil {
		return zero, deviceActionError(err)
	}
	if fresh.Ticket != ticket || fresh.At.Before(actor.At) || !validSession(fresh) {
		return zero, chatcore.Denied
	}
	saved, ok := fresh.Registry.Machines[action.Target]
	if !ok || saved.ID != result.ID || saved.Revision != result.Revision || saved.Epoch != result.Epoch ||
		saved.Remote != result.Remote || saved.Revoked != result.Revoked {
		return zero, chatcore.Stale
	}
	if ctx.Err() != nil || tx.Commit() != nil {
		return zero, chatcore.Unavailable
	}
	return result, nil
}
