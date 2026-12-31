package m3flow

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"fmt"
	"maps"
	"strings"
	"time"
	"ultratel.local/chat/internal/devices"
	"unicode/utf8"

	n "ultratel.local/chat/internal/alerts"
	c "ultratel.local/chat/internal/chatcore"
	flow "ultratel.local/chat/internal/chatflow"
	m "ultratel.local/chat/internal/messages"
	q "ultratel.local/chat/internal/quota"
	r "ultratel.local/chat/internal/retention"
)

// mutationScope matches the message_permission trigger on the primary.
// Purpose tagging and hex framing separate this from attachment grants.
// The database can verify the signed-in subject without the raw session.
func mutationScope(environment string, t devices.Ticket) ([]byte, error) {
	scope := t.Scope
	if environment == "" || !scope.Valid() || t.Epoch == 0 || t.Session == "" ||
		!utf8.ValidString(environment) || !utf8.ValidString(scope.Account) || !utf8.ValidString(scope.Device) {
		return nil, c.Invalid
	}
	key := fmt.Sprintf("message-scope-v1:%x:%x:%d:%x:%d:%d:%x", environment, scope.Account, scope.Generation,
		scope.Device, t.Epoch, scope.PinEpoch, sha256.Sum256([]byte(t.Session)))
	digest := sha256.Sum256([]byte(key))
	return digest[:], nil
}

// SQLBase is a run-scoped authority. Only the protected issuer gets its
// staging methods. The request stack receives the narrower Open function.
type SQLBase struct {
	objects  *SQLObjects
	rooms    RoomRows
	vault    SQLObjects
	lifetime time.Duration
	defaults n.Prefs
	tones    map[string]bool
}

func NewSQLBase(objects *SQLObjects, lifetime time.Duration, defaults n.Prefs, tones map[string]bool, current func(context.Context) bool) (*SQLBase, error) {
	if objects == nil || current == nil || !objects.rooms.Configured() || objects.rooms.Environment != "staging" ||
		objects.reads.Lock == nil || objects.live == nil || objects.seal == nil || objects.open == nil ||
		lifetime <= 0 || lifetime%time.Microsecond != 0 || defaults.Owner != (c.Key{}) || defaults.Revision != 0 ||
		len(defaults.ByRoom) != 0 || !tones[defaults.Tone] || !tones[defaults.Ring] {
		return nil, c.Unavailable
	}
	for k := range tones {
		if k == "" || !utf8.ValidString(k) || strings.ContainsAny(k, "\x00\uFFFD") {
			return nil, c.Unavailable
		}
	}
	defaults.ByRoom = nil
	// Pin the same transfer authority and the contact lifetime. Copies
	// contain only immutable callbacks, never per-request state.
	bound := *objects
	bound.live = func(ctx context.Context) bool { return objects.active(ctx) && current(ctx) && objects.active(ctx) }
	// Reuse the protected row codec with room keys for non-object state.
	vault := bound
	vault.seal, vault.open = objects.rooms.Seal, objects.rooms.Open
	return &SQLBase{objects: &bound, rooms: objects.rooms, vault: vault, lifetime: lifetime, defaults: defaults, tones: maps.Clone(tones)}, nil
}

func (v *SQLBase) active(ctx context.Context) bool {
	return v != nil && v.objects != nil && v.objects.active(ctx)
}

func (v *SQLBase) aad(kind string, key any) []byte {
	data, _ := json.Marshal([]any{"authority.base.v1", v.rooms.Environment, kind, key})
	return data
}

// One synchronous transaction, one authenticated caller. Snapshot evidence
// stays private even when a returned directory or map is subsequently mutated.
type baseTx struct {
	// Keep issuer and worker methods out of the transaction's method set.
	service                   *SQLBase
	ctx                       context.Context
	tx                        *sql.Tx
	actor                     c.Actor
	latest                    time.Time
	operation                 string
	hold                      q.Hold
	holdVersion, limitVersion uint64
	policy                    r.Policy
	head, roomVersion         uint64
	cap                       r.Period
	prefs                     n.Prefs
	patch                     string
	cleanup                   r.Clean
	tombstone                 m.Message
	request                   flow.Request
	allocation                m.Allocation
	class, event              string
	checkedBoundary           bool
}

func (v *SQLBase) transaction(ctx context.Context, tx *sql.Tx) (*baseTx, error) {
	if !v.active(ctx) || tx == nil {
		return nil, c.Unavailable
	}
	return &baseTx{service: v, ctx: ctx, tx: tx}, nil
}

func (b *baseTx) fresh(a c.Actor) (c.Actor, error) {
	if b == nil || !b.service.active(b.ctx) || b.tx == nil {
		return c.Actor{}, c.Unavailable
	}
	if !validSession(a) || !roomKeyValid(a.Key()) || !b.actor.At.IsZero() &&
		(a.Ticket != b.actor.Ticket || !a.At.Equal(b.actor.At)) {
		return c.Actor{}, c.Denied
	}
	f, err := b.service.objects.check(b.ctx, b.tx, a)
	if err != nil {
		return c.Actor{}, err
	}
	if f.Key() != a.Key() || f.At.Before(b.latest) || !b.service.active(b.ctx) {
		return c.Actor{}, c.Denied
	}
	if b.actor.At.IsZero() {
		b.actor = a
		b.actor.Registry = a.Registry.Copy()
	}
	b.latest = f.At
	return f, nil
}

func (b *baseTx) begin(a c.Actor, op string) error {
	if _, err := b.fresh(a); err != nil {
		return err
	}
	if b.operation != "" {
		return c.Stale
	}
	b.operation = op
	return nil
}

func (b *baseTx) take(a c.Actor, op string) error {
	if b == nil || b.operation != op {
		return c.Stale
	}
	b.operation = "done"
	_, err := b.fresh(a)
	return err
}

// Recheck after every potentially delayed callback or final SQL change.
func (b *baseTx) terminal(until ...time.Time) error {
	f, err := b.fresh(b.actor)
	if err != nil {
		return err
	}
	for _, end := range until {
		if !end.IsZero() && !end.After(f.At) {
			return c.Stale
		}
	}
	if !b.service.active(b.ctx) {
		return c.Unavailable
	}
	return nil
}

func (b *baseTx) rows() m.MessageRows { return m.MessageRows{Ctx: b.ctx, Tx: b.tx} }
