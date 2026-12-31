// Private settlement pool only. No HTTP route, login capability or signer.
package inbox

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"database/sql"
	"time"

	"ultratel.local/chat/internal/admin"
	c "ultratel.local/chat/internal/chatcore"
	r "ultratel.local/chat/m5runtime"
)

// The provisioned recipient must check the environment, re-read authoritative
// state, never undo a newer revision, and durably deduplicate the effect and
// its signed terminal receipt. This is not a grant to approve an application.
type PolicyReceiver interface {
	ReconcilePolicy(context.Context, admin.Event) (r.Final, []byte, error)
}

type policyPage struct {
	revision int64
	id       string
}

func validPolicyEvent(e admin.Event) bool {
	if !actionID.MatchString(e.ID) || e.Recipient.ID != "" || !token.MatchString(e.Target) || e.Created.IsZero() || e.Created.After(time.Now()) {
		return false
	}
	if e.Recipient.Generation != 0 {
		return e.Topic == "quota.override" || e.Topic == "quota.clear"
	}
	switch e.Topic {
	case "registration.approve", "registration.reject":
		return true
	case "registration.set", "maintenance.set", "quota.default", "backup.schedule":
		return e.Target == "system"
	case "release.set":
		switch e.Target {
		case "IP", "PA", "AN", "TA", "MC", "WN", "WB":
			return true
		}
	case "ttl.set":
		switch e.Target {
		case "message", "image", "video", "file", "voice", "call":
			return true
		}
	}
	return false
}

// Each cursor belongs to one private loop and one pump. Use the earliest
// queued event per domain/target/generation, independent of the current page.
// Policy changes never compete for the six restriction lanes. A broadcast,
// a recipient payload or a backup.run cannot enter this selector.
func (p *Pump) pendingPolicy(ctx context.Context, after policyPage, limit int) ([]admin.Event, error) {
	if p == nil || ctx.Err() != nil || limit < 1 || limit > 64 || (after != (policyPage{}) && (after.revision < 1 || !actionID.MatchString(after.id))) {
		return nil, c.Invalid
	}
	s := p.relay.Settlement
	if !p.catalog.WorkerValid(s.Environment) || s.Environment != p.relay.Pins.Environment || r.CheckDB(ctx, s, true) != nil {
		return nil, c.Unavailable
	}
	if _, _, err := pumpIdentity(ctx, s, true); err != nil {
		return nil, c.Unavailable
	}
	tx, err := s.DB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
	if err != nil {
		return nil, c.Unavailable
	}
	defer tx.Rollback()
	var revision int64
	if tx.QueryRowContext(ctx, `SELECT revision FROM d1.control WHERE singleton AND environment=$1`, s.Environment).Scan(&revision) != nil || revision < 1 || revision > 9007199254740991 || after.revision > revision {
		return nil, c.Unavailable
	}
	const query = `WITH waiting AS (
 SELECT id,topic,target,recipient,generation,revision,created,payload='{}'::jsonb AS empty_body,
 row_number() OVER (PARTITION BY CASE WHEN topic='registration.set' THEN topic ELSE split_part(topic,'.',1) END,target,generation ORDER BY revision,id COLLATE "C") AS ordinal
 FROM d1.outbox WHERE status='queued' AND topic IN (
 'registration.set','registration.approve','registration.reject','release.set','maintenance.set',
 'quota.default','quota.override','quota.clear','ttl.set','backup.schedule'))
 SELECT id,topic,target,recipient,generation,revision,created,empty_body FROM waiting
 WHERE ordinal=1 AND (revision,id COLLATE "C")>($1::bigint,$2::text COLLATE "C")
 ORDER BY revision,id COLLATE "C" LIMIT $3`
	rows, err := tx.QueryContext(ctx, query, after.revision, after.id, limit)
	if err != nil {
		return nil, c.Unavailable
	}
	defer rows.Close()
	events := make([]admin.Event, 0, limit)
	for rows.Next() {
		e := admin.Event{Environment: s.Environment}
		var empty bool
		if rows.Scan(&e.ID, &e.Topic, &e.Target, &e.Recipient.ID, &e.Recipient.Generation, &e.Revision, &e.Created, &empty) != nil || !empty || !validPolicyEvent(e) || e.Revision < 1 || e.Revision > revision || e.Revision < after.revision || (e.Revision == after.revision && e.ID <= after.id) {
			return nil, c.Stale
		}
		e.Created = e.Created.UTC()
		events = append(events, e)
		after = policyPage{e.Revision, e.ID}
	}
	if rows.Err() != nil || rows.Close() != nil || ctx.Err() != nil || tx.Commit() != nil {
		return nil, c.Unavailable
	}
	return events, nil
}

// No transaction spans the external call. Match the selected event BEFORE
// allowing the existing verifier to choose the key and settle the row.
func (p *Pump) settlePolicy(parent context.Context, peer PolicyReceiver, e admin.Event) (string, error) {
	ctx, cancel := context.WithTimeout(parent, 10*time.Second)
	defer cancel()
	if ctx.Err() != nil || !p.catalog.WorkerValid(e.Environment) {
		return "", c.Unavailable
	}
	f, sig, err := peer.ReconcilePolicy(ctx, e)
	if err != nil || ctx.Err() != nil || f.Event != e || len(sig) != ed25519.SignatureSize || f.PayloadSHA256 != "" || (f.Outcome != "delivered" && f.Outcome != "failed") || !p.catalog.WorkerValid(e.Environment) {
		return "", c.Unavailable
	}
	if r.Settle(ctx, p.relay.Settlement, p.relay.Pins, f, bytes.Clone(sig), nil) != nil || ctx.Err() != nil {
		return "", c.Unavailable
	}
	return f.Outcome, nil
}

func (p *Pump) policyBatch(ctx context.Context, peer PolicyReceiver, after policyPage, limit int) (policyPage, Counts, error) {
	var totals Counts
	if peer == nil {
		return after, totals, c.Denied
	}
	events, err := p.pendingPolicy(ctx, after, limit)
	if err != nil {
		return after, totals, err
	}
	totals.Selected = len(events)
	totals.Pending = len(events)
	for _, event := range events {
		if ctx.Err() != nil {
			return after, totals, ctx.Err()
		}
		status, err := p.settlePolicy(ctx, peer, event)
		after = policyPage{event.Revision, event.ID}
		if err != nil {
			continue
		}
		totals.Pending--
		if status == "delivered" {
			totals.Delivered++
		} else {
			totals.Failed++
		}
	}
	if len(events) < limit {
		after = policyPage{}
	}
	if ctx.Err() != nil || totals.Pending != 0 || totals.Failed != 0 {
		return after, totals, c.Unavailable
	}
	return after, totals, nil
}
