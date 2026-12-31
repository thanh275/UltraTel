package m3flow

import (
	"bytes"
	"context"
	"database/sql"
	"time"

	c "ultratel.local/chat/internal/chatcore"
	p "ultratel.local/chat/internal/profile"
)

// The M2 atom owns the operation ID and journal insertion. Its callbacks
// receive no command ID. Use the current SQL transaction as the single-use
// link between the locked intent, the mutation and the eventual M2 receipt.
type accountEdit struct {
	Family           string
	Locked, Revision uint64
}
type accountIntent struct {
	Direct, HTTP []byte
	Peers        []c.Key
}

func (e accountEdit) domain(turn string, a c.Actor, at time.Time) []any {
	return []any{"authority.private_edit.v1", "staging", turn, a.Key(), privateHash(a.Ticket), at.UnixMicro(), e}
}
func (b *accountRun) stage(ctx context.Context, tx *sql.Tx, a c.Actor, e accountEdit, v accountIntent) error {
	if len(v.Direct) != 32 || v.HTTP != nil && len(v.HTTP) != 32 || e.Locked == 0 || e.Revision == 0 {
		return c.Invalid
	}
	var turn string
	if tx.QueryRowContext(ctx, `SELECT pg_current_xact_id()::text WHERE current_setting('transaction_isolation')='serializable'
  AND NOT pg_is_in_recovery()`).Scan(&turn) != nil || turn == "" {
		return c.Unavailable
	}
	sealed, err := accountSeal(ctx, b.People.Seal, b.People.Open, e.domain(turn, a, a.At), v)
	if err != nil {
		return err
	}
	if b.check(ctx, tx, a) != nil {
		return c.Denied
	}
	t, k := a.Ticket, a.Key()
	const q = `INSERT INTO authority.private_edit(environment,account_id,generation,device_id,device_epoch,ticket_hash,observed,family,locked,revision,sealed)
 VALUES('staging',$1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`
	return privateWrite(ctx, tx, q, k.ID, k.Generation, t.Scope.Device, t.Epoch, privateHash(t), a.At, e.Family, e.Locked, e.Revision, sealed)
}

// Approve only the exact result of the domain command on the original
// protected revision. The deferred constraint binds the selected variant
// to the journal kind before commit. A failed or abandoned load cannot commit.
func (b *accountRun) approve(ctx context.Context, tx *sql.Tx, a c.Actor, e accountEdit, actual []byte) error {
	if len(actual) != 32 {
		return c.Invalid
	}
	const q = `SELECT turn::text,sealed FROM authority.private_edit
 WHERE environment='staging' AND turn=pg_current_xact_id() AND account_id=$1 AND generation=$2
 AND device_id=$3 AND device_epoch=$4 AND ticket_hash=$5 AND observed=$6 AND family=$7
 AND locked=$8 AND revision=$9 AND mode IS NULL FOR UPDATE`
	var turn string
	var sealed []byte
	t, k := a.Ticket, a.Key()
	if tx.QueryRowContext(ctx, q, k.ID, k.Generation, t.Scope.Device, t.Epoch, privateHash(t), a.At, e.Family, e.Locked, e.Revision).Scan(&turn, &sealed) != nil {
		return c.Stale
	}
	var v accountIntent
	if accountOpen(ctx, b.People.Open, e.domain(turn, a, a.At), sealed, &v) != nil {
		return c.Stale
	}
	mode := 0
	if bytes.Equal(actual, v.Direct) {
		mode++
	}
	if bytes.Equal(actual, v.HTTP) {
		mode += 2
	}
	if mode == 0 || b.check(ctx, tx, a) != nil {
		return c.Denied
	}
	const take = `UPDATE authority.private_edit SET mode=$1 WHERE environment='staging'
 AND turn=pg_current_xact_id() AND sealed=$2 AND mode IS NULL`
	return privateWrite(ctx, tx, take, mode, sealed)
}

func (b *accountRun) store(ctx context.Context, tx *sql.Tx, a c.Actor, locked uint64, next p.Person) (bool, error) {
	if next.Key != a.Key() || !next.Active || b.check(ctx, tx, a) != nil {
		return false, c.Denied
	}
	if err := b.People.StorePerson(ctx, tx, next, locked); err != nil {
		return false, err
	}
	if err := b.People.ConfirmCurrent(ctx, tx, next); err != nil {
		return false, err
	}
	if err := b.check(ctx, tx, a); err != nil {
		return false, err
	}
	return true, nil
}

// CheckAccountReplay supplements the host replay authority. Never run a
// new edit or consume a second one-use asset when the M2 receipt exists.
func (s *PrivateAccount) CheckAccountReplay(ctx context.Context, tx *sql.Tx, a c.Actor, r c.Receipt) error {
	var expected string
	switch r.Command.Kind {
	case "editProfile", "updateProfile":
		expected = "profile"
	case "setPrivacy":
		expected = "privacy"
	case "saveSettings":
		expected = "settings"
	default:
		return nil
	}
	if s == nil {
		return c.Unavailable
	}
	b := s.run.Load()
	k, t := a.Key(), a.Ticket
	if r.Command.Actor != k || r.Subject != k.ID || r.Command.Resource != k.ID || r.Seq != 0 ||
		r.At.IsZero() || r.At.After(a.At) || b.check(ctx, tx, a) != nil {
		return c.Denied
	}
	const q = `SELECT e.turn::text,e.locked,e.sealed FROM authority.private_edit e
 JOIN authority.private_receipt u USING(environment,turn) JOIN m2.operations o ON o.event_id=u.event_id
 WHERE e.environment='staging' AND e.account_id=$1 AND e.generation=$2 AND e.device_id=$3 AND e.device_epoch=$4
 AND e.ticket_hash=$5 AND e.observed=$6 AND e.family=$7 AND e.revision=$8 AND e.mode IS NOT NULL
 AND o.owner_id=$1 AND o.generation=$2 AND o.operation_id=$9 AND o.kind=$10 AND o.binding=$11
 AND o.event_id=$12 AND o.subject=$1 AND o.resource=$1 AND o.committed_at=$6 AND o.revision=$8 AND o.item_seq=0`
	var turn string
	var sealed []byte
	e := accountEdit{Family: expected, Revision: r.Revision}
	if tx.QueryRowContext(ctx, q, k.ID, k.Generation, t.Scope.Device, t.Epoch, privateHash(t), r.At, expected,
		r.Revision, r.Command.ID, r.Command.Kind, r.Command.ContentBinding, r.EventID).Scan(&turn, &e.Locked, &sealed) != nil {
		return c.Denied
	}
	var v accountIntent
	if accountOpen(ctx, b.People.Open, e.domain(turn, a, r.At), sealed, &v) != nil || len(v.Direct) != 32 {
		return c.Stale
	}
	d, locked, err := b.directory(ctx, tx, a, v.Peers)
	if err != nil || locked <= e.Locked {
		return c.Denied
	}
	now := d.People[k].Version
	if expected == "settings" {
		now = d.People[k].Settings.Revision
	}
	if now < r.Revision {
		return c.Stale
	}
	return b.check(ctx, tx, a)
}
