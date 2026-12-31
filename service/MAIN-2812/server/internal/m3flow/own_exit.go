package m3flow

import (
	"context"
	"database/sql"
	"maps"
	"reflect"
	"regexp"

	"ultratel.local/chat/internal/alerts"
	"ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/control"
	"ultratel.local/chat/internal/devices"
)

var ownExitOperation = regexp.MustCompile(`^[0-9a-f]{32}$`)

// EndOwnSession is private to the trusted in-process host after separate fresh,
// one-use A3 proof bound to own logout, the exact op, environment and ticket.
// A ticket alone is insufficient. DeviceRows must atomically enforce the live
// session fence through commit and deduplicate the bound logout receipt with
// the registry, outbox, invalidation and target writes.
func (api M2API) EndOwnSession(ctx context.Context, t devices.Ticket, op string, rows DeviceRows) error {
	if nilDeviceInput(ctx) || ctx.Done() == nil || ctx.Err() != nil || api.DB == nil ||
		nilDeviceInput(api.Authority) || nilDeviceInput(rows) {
		return chatcore.Unavailable
	}
	if !ownExitOperation.MatchString(op) {
		return chatcore.Invalid
	}
	if !t.Scope.Valid() || t.Session == "" || t.Epoch == 0 {
		return chatcore.Denied
	}
	environment := api.Authority.Environment()
	if environment == "" || ctx.Err() != nil {
		return chatcore.Unavailable
	}
	live := func() bool {
		return api.Authority.Environment() == environment && ctx.Err() == nil
	}
	tx, err := api.DB.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return chatcore.Unavailable
	}
	defer tx.Rollback()
	if !live() {
		return chatcore.Unavailable
	}
	actor, err := api.lockDeviceActor(ctx, tx, t, rows)
	if err != nil {
		return deviceActionError(err)
	}
	actor.Registry = actor.Registry.Copy()
	if actor.Ticket != t || !validSession(actor) {
		return chatcore.Denied
	}
	id := t.Scope.Device
	own, ok := actor.Registry.Machines[id]
	if !ok || own.ID != id || own.Session != t.Session || own.Epoch != t.Epoch || !own.Unlocked {
		return chatcore.Denied
	}
	if own.Revision == 0 {
		return chatcore.Stale
	}
	action := devices.Action{Kind: "logout", Target: id, Revision: own.Revision}
	locked := actor
	locked.Registry = actor.Registry.Copy()
	if !live() {
		return chatcore.Unavailable
	}
	targets, err := rows.LockTargets(ctx, tx, locked, op, action)
	if err != nil {
		return deviceActionError(err)
	}
	if targets == nil {
		return chatcore.Unavailable
	}
	targets = maps.Clone(targets)
	if !live() {
		return chatcore.Unavailable
	}
	fresh, err := api.lockDeviceActor(ctx, tx, t, rows)
	if err != nil {
		return deviceActionError(err)
	}
	fresh.Registry = fresh.Registry.Copy()
	if fresh.Ticket != t || fresh.At.Before(actor.At) || !validSession(fresh) {
		return chatcore.Denied
	}
	if !reflect.DeepEqual(fresh.Registry, actor.Registry) {
		return chatcore.Stale
	}
	if !live() {
		return chatcore.Unavailable
	}
	own.Revision, err = chatcore.Next(own.Revision)
	if err != nil {
		return deviceActionError(err)
	}
	own.Epoch, err = chatcore.Next(own.Epoch)
	if err != nil {
		return deviceActionError(err)
	}
	own.Revoked = true
	own.Unlocked = false
	next := actor.Registry.Copy()
	next.Machines[id] = own
	event := next.Event("revoked", id)
	if next.Current(t) || event != (devices.Event{
		Kind: "revoked", Account: t.Scope.Account, Target: id,
		Generation: t.Scope.Generation, Revision: own.Revision,
	}) {
		return chatcore.Stale
	}
	change := control.DeviceChange{
		Next:   next,
		Events: []devices.Event{event},
		Invalidations: []control.DeviceInvalidation{{
			Ticket: t, Epoch: own.Epoch, Revision: own.Revision, Kind: event.Kind,
		}},
	}
	retired, err := alerts.RetireTargets(targets, change.Invalidations)
	if err != nil {
		return deviceActionError(err)
	}
	if !live() {
		return chatcore.Unavailable
	}
	registrations := alerts.TargetRows{Ctx: ctx, Tx: tx, Environment: environment}
	if err := registrations.Revoke(t); err != nil {
		return deviceActionError(err)
	}
	if !live() {
		return chatcore.Unavailable
	}
	n, err := rows.SaveDevices(ctx, tx, fresh, op, action, change, retired)
	if err != nil {
		return deviceActionError(err)
	}
	if n != 1 {
		return chatcore.Stale
	}
	if !live() || tx.Commit() != nil {
		return chatcore.Unavailable
	}
	return nil
}
