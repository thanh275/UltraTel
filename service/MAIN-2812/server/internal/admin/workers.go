package admin

import (
	"context"
	"database/sql"
	"encoding/json"
	"strconv"
	"time"

	"ultratel.local/chat/internal/alerts"
	"ultratel.local/chat/internal/backup"
	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/snapshot"
)

type noticeBody struct {
	Kind string `json:"kind"`
	Text Pair   `json:"text"`
}

func enqueue(ctx context.Context, tx *sql.Tx, p effect) error {
	x := p.Command
	content := "{}"
	if one(x.Action, "notice.all", "notice.one") {
		raw, e := json.Marshal(noticeBody{x.Mode, Pair{x.VI, x.EN}})
		if e != nil {
			return invalid
		}
		content = string(raw)
	}
	const insert = `INSERT INTO d1.outbox(id,recipient,generation,topic,target,revision,payload,status) `
	if x.Action == "notice.all" {
		res, e := tx.ExecContext(ctx, insert+`SELECT $1,id,generation,$2,$3,$4,$5::jsonb,'queued' FROM d1.accounts WHERE status='active'`, p.ID, x.Action, x.Target, p.Next.Revision, content)
		if e != nil {
			return missing
		}
		n, e := res.RowsAffected()
		if e != nil || n != p.Count {
			return conflict
		}
		return nil
	}
	recipient := ""
	if x.Action == "notice.one" {
		recipient = x.Target
	}
	return changed(tx.ExecContext(ctx, insert+`VALUES($1,$2,$3,$4,$5,$6,$7::jsonb,'queued')`, p.ID, recipient, p.Generation, x.Action, x.Target, p.Next.Revision, content))
}

// Events never contain the operator, session, proof, audit reason or user content.
// Receiver must implement atomic deduplication by (ID, Recipient), re-check grants
// at delivery, and return a verified final receipt. Transport acceptance is not delivery.
type Event struct {
	ID, Environment, Topic, Target string
	Recipient                      c.Key
	Revision                       int64
	Created                        time.Time
}
type Ack struct {
	Event  Event
	Result string
	At     time.Time
}
type Worker interface {
	Control(context.Context, Event) (Ack, error)
	Notice(context.Context, Event, alerts.Notice, Pair) (Ack, error)
	Pull(context.Context, Event, Schedule) (backup.Pin, snapshot.Receipt, error)
}
type Schedule struct {
	EveryHours, KeepDays int
	Previous             time.Time
}

func schedule(ctx context.Context, tx *sql.Tx, v config) (Schedule, error) {
	var last sql.NullTime
	if tx.QueryRowContext(ctx, `SELECT max(completed) FROM d1.backups`).Scan(&last) != nil || last.Time.After(time.Now()) {
		return Schedule{}, missing
	}
	return Schedule{v.EveryHours, v.KeepDays, last.Time}, nil
}

// Due is invoked by the trusted scheduler, never by a public request. No retention
// deletion here: the Mac reports candidates and keeps the last verified copy.
func (s Service) Due(ctx context.Context) error {
	if s.DB == nil {
		return missing
	}
	tx, e := s.DB.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if e != nil {
		return missing
	}
	defer tx.Rollback()
	v, e := s.load(ctx, tx, true)
	if e != nil {
		return e
	}
	b, e := schedule(ctx, tx, v)
	if e != nil {
		return e
	}
	if !b.Previous.IsZero() && time.Now().Before(b.Previous.Add(time.Duration(b.EveryHours)*time.Hour)) {
		return nil
	}
	id, e := binding([]any{s.Environment, "scheduled", b.Previous})
	if e != nil {
		return e
	}
	_, e = tx.ExecContext(ctx, `INSERT INTO d1.outbox(id,recipient,generation,topic,target,revision,payload,status) VALUES($1,'',0,'backup.run','system',$2,'{}','queued') ON CONFLICT DO NOTHING`, id, v.Revision)
	if e != nil {
		return missing
	}
	return tx.Commit()
}
func (s Service) completeBackup(ctx context.Context, tx *sql.Tx, v config, ev Event, w Worker) (string, error) {
	b, e := schedule(ctx, tx, v)
	if e != nil {
		return "", e
	}
	b.Previous = b.Previous.UTC()
	pin, r, e := w.Pull(ctx, ev, b)
	if e != nil {
		return "", missing
	}
	m, e := backup.Seal(pin)
	if e != nil || m.At.Nanosecond()%1000 != 0 || r.At.Nanosecond()%1000 != 0 || m.Environment != ev.Environment || m.At.Before(ev.Created) || !m.At.After(b.Previous) || r.Environment != ev.Environment || r.Snapshot != m.ID || r.At.Before(m.At) || r.At.After(time.Now()) || r.Watermark != m.Ledger || r.Bytes != m.Bytes || r.Items != len(m.Items) {
		return "", missing
	}
	if e = changed(tx.ExecContext(ctx, `INSERT INTO d1.backups(snapshot,job,captured,completed,high_water,bytes,items) VALUES($1,$2,$3,$4,$5,$6,$7)`, r.Snapshot, ev.ID, m.At, r.At, strconv.FormatUint(r.Watermark, 10), r.Bytes, r.Items)); e != nil {
		return "", e
	}
	var ok bool
	if tx.QueryRowContext(ctx, `SELECT completed=$2 AND snapshot=$3 AND bytes=$4 AND items=$5 AND high_water=$6 FROM d1.backups WHERE job=$1`, ev.ID, r.At, m.ID, m.Bytes, len(m.Items), strconv.FormatUint(m.Ledger, 10)).Scan(&ok) != nil || !ok {
		return "", missing
	}
	// Record the exact accepted backup, not just the terminal word verified.
	// Recreate the signed payload using the locked job and the actual schedule.
	pin.Manifest = m
	return binding(BackupCompletion{Pin: pin, Receipt: r, Schedule: b})
}
func (s Service) notify(ctx context.Context, tx *sql.Tx, ev Event, raw []byte, w Worker) (Ack, error) {
	var b noticeBody
	var active bool
	if !ev.Recipient.Valid() || json.Unmarshal(raw, &b) != nil || !one(b.Kind, "update", "maintenance", "incident", "notice") || s.text(ctx, "notice", b.Text) != nil {
		return Ack{}, denied
	}
	if tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM d1.accounts WHERE id=$1 AND generation=$2 AND status='active')`, ev.Recipient.ID, ev.Recipient.Generation).Scan(&active) != nil {
		return Ack{}, missing
	}
	if !active {
		return Ack{ev, "failed", time.Now().UTC()}, nil
	}
	// Even a broadcast is projected as a one-recipient notice, never to future accounts.
	ref, e := binding([]any{ev.Environment, ev.ID, ev.Recipient})
	if e != nil {
		return Ack{}, e
	}
	n := alerts.Notice{ID: ref, Source: "admin", Kind: b.Kind, To: ev.Recipient, BodyRef: ref}
	return w.Notice(ctx, ev, n, b.Text)
}

// Deliver takes a selected key from a private queue poller. The receiver must not
// block waiting for a Mac or an end-user: return unavailable while still pending.
func (s Service) Deliver(ctx context.Context, id, recipient string, generation uint64, w Worker) error {
	if s.DB == nil || w == nil || !token.MatchString(id) {
		return missing
	}
	tx, e := s.DB.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if e != nil {
		return missing
	}
	defer tx.Rollback()
	v, e := s.load(ctx, tx, false)
	if e != nil {
		return e
	}
	ev := Event{ID: id, Recipient: c.Key{ID: recipient, Generation: generation}, Environment: s.Environment}
	var raw []byte
	var status string
	if tx.QueryRowContext(ctx, `SELECT topic,target,revision,payload,created,status FROM d1.outbox WHERE id=$1 AND recipient=$2 AND generation=$3 FOR UPDATE SKIP LOCKED`, id, recipient, generation).Scan(&ev.Topic, &ev.Target, &ev.Revision, &raw, &ev.Created, &status) != nil {
		return conflict
	}
	if status != "queued" {
		return nil
	}
	if ev.Revision > v.Revision {
		return conflict
	}
	proof := ""
	result := "verified"
	if ev.Topic == "backup.run" {
		if proof, e = s.completeBackup(ctx, tx, v, ev, w); e != nil {
			return e
		}
	} else {
		var a Ack
		if one(ev.Topic, "notice.one", "notice.all") {
			a, e = s.notify(ctx, tx, ev, raw, w)
		} else {
			a, e = w.Control(ctx, ev)
		}
		if e != nil || a.Event != ev || a.At.Before(ev.Created) || a.At.After(time.Now()) || !one(a.Result, "delivered", "failed") {
			return missing
		}
		result = a.Result
	}
	if e = changed(tx.ExecContext(ctx, `UPDATE d1.outbox SET status=$4,updated=clock_timestamp() WHERE id=$1 AND recipient=$2 AND generation=$3 AND status='queued'`, id, recipient, generation, result)); e != nil {
		return e
	}
	if e = audit(ctx, tx, id, "worker", Command{Action: ev.Topic, Target: ev.Target, Expected: ev.Revision, Reason: "operations"}, ev.Revision, result, proof, result); e != nil {
		return e
	}
	return tx.Commit()
}

// ReceiveNotice is the receiving N1 projection, inside a current chat transaction.
// No system actor can be substituted for an authenticated recipient. The inbox
// commits the seen marker with its projection before acknowledging delivery.
func ReceiveNotice(a c.Actor, feed alerts.TrustedFeed, id string, seen map[string]bool) (alerts.Notice, bool, error) {
	if seen == nil || feed == nil || a.Authorize() != nil {
		return alerts.Notice{}, false, denied
	}
	n, deliver, e := alerts.Official(a, feed, id, seen)
	if e != nil || !deliver {
		return alerts.Notice{}, false, e
	}
	if n.Source != "admin" || n.All || n.To != a.Key() || n.BodyRef != id {
		return alerts.Notice{}, false, denied
	}
	return n, true, nil
}
