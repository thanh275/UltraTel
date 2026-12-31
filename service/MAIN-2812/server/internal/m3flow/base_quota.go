package m3flow

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"unicode/utf8"

	c "ultratel.local/chat/internal/chatcore"
	q "ultratel.local/chat/internal/quota"
)

func (b *baseTx) ledger() q.Ledger {
	return q.Ledger{Ctx: b.ctx, Tx: b.tx, Environment: b.service.rooms.Environment}
}

func validBaseReservation(a c.Actor, cmd c.Command, kind string, size int64) bool {
	if cmd.Kind != "reserveSpace" || cmd.Actor != a.Key() || !validPublicationID(cmd.Resource) ||
		cmd.ID == "" || len(cmd.ID) > 512 || !utf8.ValidString(cmd.ID) || strings.ContainsAny(cmd.ID+cmd.Resource, "\x00\uFFFD") || size < 1 {
		return false
	}
	raw, err := json.Marshal([]any{"M2", "reserveSpace", cmd.Resource, map[string]any{
		"object": cmd.Resource, "kind": kind, "size": size, "request_id": cmd.ID}})
	digest := sha256.Sum256(raw)
	return err == nil && cmd.ContentBinding == hex.EncodeToString(digest[:])
}

// PrepareHold is intentionally read-only. The runtime fence independently
// locks and compares policy and book, then owns the single ledger write.
func (b *baseTx) PrepareHold(a c.Actor, cmd c.Command, kind string, size int64) (q.Policy, q.Book, q.Hold, string, error) {
	fail := func(err error) (q.Policy, q.Book, q.Hold, string, error) {
		return q.Policy{}, q.Book{}, q.Hold{}, "", err
	}
	if err := b.begin(a, "reserve"); err != nil {
		return fail(err)
	}
	if !validBaseReservation(a, cmd, kind, size) {
		return fail(c.Invalid)
	}
	policy, err := b.service.rooms.limits(b.ctx, b.tx, a.Key())
	if err != nil {
		return fail(err)
	}
	book, err := b.ledger().Lock(a)
	if err != nil {
		return fail(err)
	}
	if book.Owner != a.Key() || book.Version == 0 || book.Version >= roomLimit {
		return fail(c.Stale)
	}
	id, err := c.NewEventID()
	if err != nil {
		return fail(err)
	}
	event, err := c.NewEventID()
	if err != nil {
		return fail(err)
	}
	if _, exists := book.Holds[id]; exists || id == event {
		return fail(c.Stale)
	}
	h := q.Hold{ID: id, Owner: a.Key(), Kind: kind, Object: cmd.Resource, Bytes: size, Until: a.At.UTC().Add(b.service.lifetime)}
	if _, err = q.ReserveSpace(a, policy, book, h); err != nil {
		return fail(err)
	}
	if err = b.terminal(h.Until); err != nil {
		return fail(err)
	}
	b.hold, b.holdVersion, b.limitVersion = h, book.Version, policy.Revision
	return policy, book, h, event, nil
}

// Direct users of ReservationUnit get the same ledger CAS. Never called
// by quotaDomain after a fenced PrepareHold.
func (b *baseTx) WriteReservation(a c.Actor, expected uint64, next q.Book) error {
	if err := b.take(a, "reserve"); err != nil {
		return err
	}
	if b.hold.ID == "" || b.holdVersion != expected || next.Owner != a.Key() || next.Holds[b.hold.ID] != b.hold {
		return c.Stale
	}
	policy, err := b.service.rooms.limits(b.ctx, b.tx, a.Key())
	if err != nil {
		return err
	}
	if policy.Revision != b.limitVersion {
		return c.Stale
	}
	if err = b.terminal(b.hold.Until); err != nil {
		return err
	}
	if err = b.ledger().Reserve(b.actor, policy, b.hold, expected, next); err != nil {
		return err
	}
	return b.terminal(b.hold.Until)
}

func (b *baseTx) ReadHold(a c.Actor, id string) (q.Hold, error) {
	if _, err := b.fresh(a); err != nil {
		return q.Hold{}, err
	}
	if _, err := b.service.rooms.limits(b.ctx, b.tx, a.Key()); err != nil {
		return q.Hold{}, err
	}
	hold, err := b.ledger().ReadHold(a, id)
	if err != nil {
		return q.Hold{}, err
	}
	if hold.Owner != a.Key() || id == "" || hold.ID != id || hold.Until.IsZero() {
		return q.Hold{}, c.Stale
	}
	if err = b.terminal(hold.Until); err != nil {
		return q.Hold{}, err
	}
	return hold, nil
}
