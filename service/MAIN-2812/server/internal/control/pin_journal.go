package control

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"regexp"
	"strconv"

	"ultratel.local/chat/internal/access"
	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
	"ultratel.local/chat/internal/identity"
	"ultratel.local/chat/internal/notify"
)

// PINJournalDDL is offline DDL after EntryClaimDDL. Keep event and original
// per-session deliveries immutable. A delivery worker must claim by delivery_id,
// reauthorize the original recipient and deduplicate by event ID and session.
const PINJournalDDL = `CREATE TABLE authority.pin_event (
 environment text NOT NULL, claim_id text NOT NULL,
 event_id text NOT NULL CHECK(event_id ~ '^[0-9a-f]{48}$'),
 sealed bytea NOT NULL CHECK(octet_length(sealed) BETWEEN 1 AND 131072),
 PRIMARY KEY(environment,event_id), UNIQUE(environment,claim_id),
 FOREIGN KEY(environment,claim_id) REFERENCES authority.entry_claim
);
CREATE TABLE authority.pin_delivery (
 environment text NOT NULL, event_id text NOT NULL,
 ordinal integer NOT NULL CHECK(ordinal>=0),
 delivery_id text NOT NULL CHECK(delivery_id ~ '^[0-9a-f]{48}$'),
 sealed bytea NOT NULL CHECK(octet_length(sealed) BETWEEN 1 AND 131072),
 PRIMARY KEY(environment,delivery_id), UNIQUE(environment,event_id,ordinal),
 FOREIGN KEY(environment,event_id) REFERENCES authority.pin_event
);
REVOKE ALL ON TABLE authority.pin_event,authority.pin_delivery FROM PUBLIC;`

// Seal is a trusted local authenticated protector (associated data, payload).
// Do not retain inputs or contact the delivery broker while holding tx.
type PINJournal struct {
	Environment string
	Seal        func(context.Context, []byte, []byte) ([]byte, error)
}

type pinEventRecord struct {
	Scope    access.Scope
	Reply    Result
	Original []devices.Event
	Planned  devices.Event
	Count    int
}

type pinRecipientRecord struct {
	Envelope notify.Envelope
	Ticket   devices.Ticket
}

var pinReference = regexp.MustCompile(`^[A-Za-z0-9_-]{1,96}$`)
var pinEventID = regexp.MustCompile(`^[0-9a-f]{48}$`)

func (j PINJournal) protect(ctx context.Context, scope []string, value any) ([]byte, error) {
	if ctx.Err() != nil {
		return nil, identity.Unavailable
	}
	aad, err := json.Marshal(scope)
	if err != nil {
		return nil, identity.Unavailable
	}
	raw, err := json.Marshal(value)
	defer clear(raw)
	if err != nil || len(raw) > 65536 {
		return nil, identity.Unavailable
	}
	// Protectors can transform their input in place. Retain independent
	// plaintext until the no-plaintext check and return a detached copy.
	input := bytes.Clone(raw)
	defer clear(input)
	sealed, err := j.Seal(ctx, aad, input)
	if err != nil || len(sealed) == 0 || len(sealed) > 131072 || ctx.Err() != nil || bytes.Equal(raw, sealed) {
		return nil, identity.Unavailable
	}
	return bytes.Clone(sealed), nil
}

func pinInsert(ctx context.Context, tx *sql.Tx, query string, args ...any) error {
	r, err := tx.ExecContext(ctx, query, args...)
	if err != nil || ctx.Err() != nil {
		return identity.Unavailable
	}
	n, err := r.RowsAffected()
	if err != nil || n != 1 {
		return identity.Unavailable
	}
	return nil
}

// pinUnit and loginPINStore move planned events out of Mutation.Outbox.
// A non-nil, empty plan is valid when there are no other recipient sessions.
func pinEvent(in Input, m Mutation, alert, login bool) (devices.Event, error) {
	var zero devices.Event
	r, id := m.Next.Registry, in.Scope.Device
	if !in.Scope.Valid() || r.Scope(id) != in.Scope || r.Machines == nil || alert && login {
		return zero, identity.Denied
	}
	if m.Reply.Status != access.Open && m.Reply.Ticket != (devices.Ticket{}) ||
		m.Reply.Status != access.Restart && m.Reply.Restart != nil {
		return zero, identity.Denied
	}
	switch m.Reply.Status {
	case access.Open:
		if !r.Current(m.Reply.Ticket) || m.Reply.Ticket.Scope != in.Scope ||
			!r.Machines[id].Unlocked || (in.NewSession != "") != login || alert {
			return zero, identity.Denied
		}
		if login {
			if m.Reply.Ticket.Session != in.NewSession {
				return zero, identity.Stale
			}
			return r.Event("new_device", id), nil
		}
	case access.Wrong, access.Timed:
		if login {
			return zero, identity.Denied
		}
		if alert {
			d := r.Machines[id]
			n := d.Attempts.Failures
			if d.ID != id || d.Revision == 0 || !d.Attempts.For(in.Scope) || d.Remote || d.Unlocked ||
				d.Revoked && (!d.PendingRetry() || in.NewSession == "" || in.NewSession == d.Session || in.Current != (devices.Ticket{})) ||
				!(n == 1 || n == 2 || n == 5 || n == 10 || n >= 15) {
				return zero, identity.Denied
			}
			ev := r.Event("wrong_pin", id)
			ev.FailNo = n
			return ev, nil
		}
	case access.Restart:
		if m.Reply.Restart == nil || *m.Reply.Restart != (access.Request{Scope: in.Scope, Operation: in.Operation}) {
			return zero, identity.Denied
		}
	case access.RemoteLocked:
	default:
		return zero, identity.Denied
	}
	if alert || login {
		return zero, identity.Denied
	}
	return zero, nil
}

func (j PINJournal) Store(ctx context.Context, tx *sql.Tx, claimID, eventID string, in Input, m Mutation, alerts []notify.PINAlert, notices []LoginNotice) error {
	if missingPINValue(ctx) || ctx.Err() != nil || tx == nil || j.Seal == nil || !pinReference.MatchString(j.Environment) ||
		!pinReference.MatchString(claimID) || !pinEventID.MatchString(eventID) || claimID == in.Operation || in.Operation == "" {
		return identity.Unavailable
	}
	// planLoginNotices can return a nil slice when the only eligible
	// session is the new one. The successful mutation defines the event.
	fresh := m.Reply.Status == access.Open && in.NewSession != ""
	if !fresh && len(notices) != 0 || fresh && alerts != nil {
		return identity.Denied
	}
	ev, err := pinEvent(in, m, alerts != nil, fresh)
	if err != nil {
		return err
	}
	if len(m.Outbox) > 1 || len(m.Outbox) == 1 && (ev.Kind == "" || m.Outbox[0] != ev) {
		return identity.Denied
	}
	var ok bool
	const lock = `SELECT current_setting('transaction_isolation')='serializable' FROM authority.entry_claim
 WHERE environment=$1 AND claim_id=$2 AND device=$3 AND action='unlock'
 AND finalized_at IS NULL AND until_at>clock_timestamp() FOR UPDATE`
	if tx.QueryRowContext(ctx, lock, j.Environment, claimID, in.Scope.Device).Scan(&ok) != nil || !ok {
		return identity.Denied
	}
	record := pinEventRecord{in.Scope, m.Reply, m.Outbox, ev, len(alerts) + len(notices)}
	// Validate coverage without regenerating or changing the original plan.
	if ev.Kind != "" {
		eligible := 0
		for key, d := range m.Next.Registry.Machines {
			if key != ev.Target && d.Session != "" && !d.Revoked && !d.Remote {
				eligible++
			}
		}
		if eligible != record.Count {
			return identity.Stale
		}
	}
	sealed, err := j.protect(ctx, []string{"authority.pin_event.v1", j.Environment, claimID, eventID}, record)
	if err != nil {
		return err
	}
	const insert = `INSERT INTO authority.pin_event(environment,claim_id,event_id,sealed) VALUES ($1,$2,$3,$4)`
	if err := pinInsert(ctx, tx, insert, j.Environment, claimID, eventID, sealed); err != nil {
		return err
	}
	reg := m.Next.Registry
	sessions := make(map[string]bool)
	var previous string
	store := func(i int, envelope notify.Envelope, to devices.Ticket) error {
		id := to.Scope.Device
		if id <= previous || id == in.Scope.Device || sessions[to.Session] || !reg.Current(to) || reg.Machines[id].Remote ||
			envelope.Event != ev || envelope.Session != to.Session || envelope.ID != eventID {
			return identity.Denied
		}
		previous = id
		sessions[to.Session] = true
		delivery, err := c.NewEventID()
		if err != nil {
			return identity.Unavailable
		}
		scope := []string{"authority.pin_delivery.v1", j.Environment, claimID, eventID, delivery, strconv.Itoa(i)}
		data, err := j.protect(ctx, scope, pinRecipientRecord{envelope, to})
		if err != nil {
			return err
		}
		const q = `INSERT INTO authority.pin_delivery(environment,event_id,ordinal,delivery_id,sealed) VALUES ($1,$2,$3,$4,$5)`
		if err := pinInsert(ctx, tx, q, j.Environment, eventID, i, delivery, data); err != nil {
			return err
		}
		return bindSecurityPIN(ctx, tx, j.Environment, delivery, i, envelope, to)
	}
	for i, x := range alerts {
		e, t := x.Values()
		if err := store(i, e, t); err != nil {
			return err
		}
	}
	for i, x := range notices {
		e, t := x.Values()
		if err := store(i, e, t); err != nil {
			return err
		}
	}
	if ctx.Err() != nil {
		return identity.Unavailable
	}
	return nil
}
