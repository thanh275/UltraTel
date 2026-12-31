package m3flow

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"maps"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"ultratel.local/chat/internal/access"
	"ultratel.local/chat/internal/alerts"
	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
	"ultratel.local/chat/internal/notify"
)

var deviceDispatchID = regexp.MustCompile(`^pd_[0-9a-f]{48}$`)

// A queue item is only a hint. The view requires the original, still live
// registration and installation, the exact device fences and an unspent ID.
// Lock the single immutable dispatch before opening its protected registry.
const noticeSource = ` FROM authority.private_device_dispatch f
 JOIN authority.private_device_event e USING(environment,turn,ordinal)
 JOIN authority.private_device_turn t USING(environment,turn)
 JOIN authority.private_pending_dispatch v ON (v.environment,v.id)=(f.environment,f.id)
 JOIN authority.principal p ON (p.environment,p.account_id,p.generation)=(t.environment,t.account_id,t.generation)
 WHERE f.environment='staging' AND f.id=$1 AND f.claimed_at IS NULL AND f.turn<>pg_current_xact_id()
 AND current_setting('transaction_isolation')='serializable' AND NOT pg_is_in_recovery()`

type noticeClaim struct {
	id, turn                                    string
	ordinal                                     int
	event                                       devices.Event
	epoch, revision, issued, version            uint64
	observed, until                             time.Time
	digest, ended, handleHash, installationHash []byte
	target                                      alerts.Target
}

func (n *noticeClaim) load(ctx context.Context, tx *sql.Tx, b *accountRun) (c.Actor, error) {
	var a c.Actor
	ev, t := &n.event, &n.target.Ticket
	const q = `SELECT f.turn::text,f.ordinal,t.account_id,t.generation,t.observed,e.device_id,e.kind,
 e.revision,e.epoch,e.ended_ticket,f.recipient,f.ticket_hash,f.recipient_revision,p.pin_epoch,
 f.issued_epoch,f.ticket_until,f.target_revision,f.handle_hash,f.installation_hash` + noticeSource + ` FOR UPDATE OF f`
	if tx.QueryRowContext(ctx, q, n.id).Scan(&n.turn, &n.ordinal, &ev.Account, &ev.Generation, &n.observed, &ev.Target, &ev.Kind,
		&ev.Revision, &n.epoch, &n.ended, &t.Scope.Device, &n.digest, &n.revision, &t.Scope.PinEpoch,
		&n.issued, &n.until, &n.target.Revision, &n.handleHash, &n.installationHash) != nil || n.observed.IsZero() || !n.observed.Before(n.until) {
		return c.Actor{}, c.Denied
	}
	t.Scope.Account, t.Scope.Generation = ev.Account, ev.Generation
	var err error
	a.Registry, n.version, err = b.Registry.Load(ctx, tx, t.Scope)
	if err != nil || n.version == 0 || a.Registry.Scope(t.Scope.Device) != t.Scope {
		return c.Actor{}, c.Stale
	}
	*t = accountTicket(a.Registry, t.Scope.Device)
	a.Ticket = *t
	x, m := a.Registry.Machines[ev.Target], a.Registry.Machines[t.Scope.Device]
	if !a.Registry.Current(*t) || !bytes.Equal(privateHash(*t), n.digest) || m.Revision != n.revision || m.Remote ||
		x.ID != ev.Target || x.Session == "" || x.Epoch != n.epoch || x.Revoked || *ev != a.Registry.Event(ev.Kind, ev.Target) {
		return c.Actor{}, c.Denied
	}
	switch ev.Kind {
	case "renamed":
		if ev.Target == m.ID || len(n.ended) != 0 {
			return c.Actor{}, c.Stale
		}
	case "released":
		// A release is only a control refresh on a separately registered
		// successor. Never look up the retired ticket's channel.
		if ev.Target != m.ID || m.Unlocked || t.Epoch <= 1 {
			return c.Actor{}, c.Stale
		}
		old := *t
		old.Epoch--
		if !bytes.Equal(n.ended, privateHash(old)) {
			return c.Actor{}, c.Stale
		}
	default:
		// There is no authenticated route here for a remote or revoked
		// installation. Its invalidation remains durable without a wake.
		return c.Actor{}, c.Denied
	}
	if !b.alive(ctx, t) || n.subject(ctx, tx, a) != nil {
		return c.Actor{}, c.Denied
	}
	a.At, err = b.Registry.CheckTicket(ctx, tx, a.Registry, *t)
	if err != nil || a.At.Before(n.observed) || !a.At.Before(n.until) || a.Registry.State(m.ID).Block(a.At) != access.Open {
		return c.Actor{}, c.Denied
	}
	// A serializable read of the eligibility view is not a lease on the
	// underlying installation. Lock that row after registry and devices,
	// before acquiring the route and invoking the permission verifier.
	observed, err := n.installationClock(ctx, tx, *t)
	if err != nil || observed.Before(a.At) || !observed.Before(n.until) {
		return c.Actor{}, c.Denied
	}
	const target = `SELECT platform,environment,handle FROM m2.alert_targets
 WHERE ticket_digest=$1 AND revision=$2 AND sha256(convert_to(handle,'UTF8'))=$3 FOR UPDATE`
	v := &n.target
	if tx.QueryRowContext(ctx, target, n.digest, v.Revision, n.handleHash).Scan(&v.Platform, &v.Environment, &v.Handle) != nil ||
		v.Platform != string(m.Info.Platform) || v.Environment != "staging" || !v.Live(a) || !utf8.ValidString(v.Handle) ||
		len(v.Handle) > 4096 || strings.IndexFunc(v.Handle, func(r rune) bool { return unicode.IsControl(r) || unicode.IsSpace(r) }) >= 0 {
		return c.Actor{}, c.Denied
	}
	return a, nil
}

// The event subject can be another installation with its own PIN state.
// Check its projection without conferring any session rights on that device.
func (n *noticeClaim) installationClock(ctx context.Context, tx *sql.Tx, t devices.Ticket) (time.Time, error) {
	var now time.Time
	const q = `SELECT clock_timestamp() FROM authority.known_installation
 WHERE environment='staging' AND account_id=$1 AND generation=$2 AND device_id=$3
 AND sha256(convert_to(installation,'UTF8'))=$4 FOR SHARE`
	s := t.Scope
	if len(n.installationHash) != 32 || tx.QueryRowContext(ctx, q, s.Account, s.Generation, s.Device, n.installationHash).Scan(&now) != nil || now.IsZero() || ctx.Err() != nil {
		return time.Time{}, c.Stale
	}
	return now, nil
}

func (n *noticeClaim) subject(ctx context.Context, tx *sql.Tx, a c.Actor) error {
	m := a.Registry.Machines[n.event.Target]
	if m.ID == a.Ticket.Scope.Device {
		// CheckTicket locks this exact row.
		return nil
	}
	h := sha256.Sum256([]byte(m.Session))
	var blocked any
	if !m.Attempts.Until.IsZero() {
		blocked = m.Attempts.Until.UTC().Truncate(time.Microsecond)
	}
	const q = `SELECT 1 FROM authority.device WHERE environment='staging'
 AND account_id=$1 AND generation=$2 AND device_id=$3 AND pin_epoch=$4 AND issued_epoch=$5
 AND device_epoch=$6 AND revision=$7 AND platform=$8 AND session_digest=$9 AND NOT revoked
 AND remote_locked=$10 AND unlocked=$11 AND failures=$12 AND blocked_until IS NOT DISTINCT FROM $13::timestamptz
 AND isfinite(valid_until) FOR SHARE`
	var ok int
	if tx.QueryRowContext(ctx, q, n.event.Account, n.event.Generation, m.ID, a.Ticket.Scope.PinEpoch, n.issued,
		m.Epoch, m.Revision, m.Info.Platform, h[:], m.Remote, m.Unlocked, m.Attempts.Failures, blocked).Scan(&ok) != nil || ok != 1 {
		return c.Stale
	}
	return nil
}

// Verify is the installed local permission checker, bound to registration,
// platform and the exact ticket. It never receives another device's secrets.
// Reopen both projections after its transaction callback before spending.
func (n *noticeClaim) spend(ctx context.Context, tx *sql.Tx, b *accountRun, a c.Actor) (time.Time, error) {
	var zero time.Time
	t := a.Ticket
	proof := a
	m := a.Registry.Machines[t.Scope.Device]
	proof.Registry.Machines = map[string]devices.Device{m.ID: m}
	proof.Registry.Owner.PhoneRef, proof.Registry.Owner.MailRef = "", ""
	if !b.alive(ctx, &t) || b.Verify(ctx, tx, proof, n.target) != nil || !b.alive(ctx, &t) {
		return zero, c.Denied
	}
	r, v, err := b.Registry.Load(ctx, tx, t.Scope)
	if err != nil || v != n.version || r.Owner != a.Registry.Owner || r.EraseSet != a.Registry.EraseSet ||
		!maps.Equal(r.Machines, a.Registry.Machines) || !b.alive(ctx, &t) || n.subject(ctx, tx, a) != nil {
		return zero, c.Stale
	}
	at, err := b.Registry.CheckTicket(ctx, tx, r, t)
	if err != nil || at.Before(a.At) || !at.Before(n.until) || r.State(m.ID).Block(at) != access.Open || !b.alive(ctx, &t) {
		return zero, c.Denied
	}
	const claim = `UPDATE authority.private_device_dispatch chosen SET claimed_at=clock_timestamp()
 WHERE chosen.environment='staging' AND chosen.id=$1 AND chosen.claimed_at IS NULL
 AND EXISTS (SELECT 1` + noticeSource + `
 AND f.turn::text=$2 AND f.ordinal=$3 AND f.recipient=$4 AND f.ticket_hash=$5 AND f.recipient_revision=$6
 AND f.target_revision=$7 AND f.handle_hash=$8 AND f.issued_epoch=$9 AND f.ticket_until=$10
 AND t.account_id=$11 AND t.generation=$12 AND t.observed=$13 AND p.pin_epoch=$14 AND p.revision=$15
 AND e.device_id=$16 AND e.kind=$17 AND e.revision=$18 AND e.epoch=$19
 AND e.ended_ticket IS NOT DISTINCT FROM $20::bytea)
 RETURNING chosen.claimed_at`
	var claimed time.Time
	done, life := ctx.Done(), b.life.Done()
	e := n.event
	var ended any
	if e.Kind == "released" {
		ended = n.ended
	}
	if tx.QueryRowContext(ctx, claim, n.id, n.turn, n.ordinal, m.ID, n.digest, n.revision, n.target.Revision, n.handleHash, n.issued, n.until,
		e.Account, e.Generation, n.observed, t.Scope.PinEpoch, r.Owner.Revision, e.Target, e.Kind, e.Revision, n.epoch, ended).Scan(&claimed) != nil ||
		claimed.Before(at) || !claimed.Before(n.until) || !b.alive(ctx, &t) {
		return zero, c.Denied
	}
	now, err := n.installationClock(ctx, tx, t)
	if err != nil || now.Before(claimed) || !now.Before(n.until) || ctx.Err() != nil {
		return zero, c.Denied
	}
	// Do not run a provider callback after the final database clock.
	select {
	case <-done:
		return zero, c.Unavailable
	case <-life:
		return zero, c.Unavailable
	default:
	}
	if b.owner.closed.Load() || b.owner.run.Load() != b {
		return zero, c.Unavailable
	}
	return claimed.UTC(), nil
}

// DeviceNotice spends the committed dispatch once. DeviceDelivery still
// runs notify.Deliver and the authenticated SendOnce lease at handoff.
func (s *PrivateAccount) DeviceNotice(ctx context.Context, id string) (c.Actor, notify.Envelope, error) {
	var zero c.Actor
	var empty notify.Envelope
	if s == nil || !deviceDispatchID.MatchString(id) {
		return zero, empty, c.Invalid
	}
	b := s.run.Load()
	if !b.live(ctx) {
		return zero, empty, c.Unavailable
	}
	tx, err := b.DB.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return zero, empty, c.Unavailable
	}
	defer tx.Rollback()
	n := noticeClaim{id: id}
	a, err := n.load(ctx, tx, b)
	if err != nil {
		return zero, empty, err
	}
	a.At, err = n.spend(ctx, tx, b, a)
	if err != nil || tx.Commit() != nil || !b.alive(ctx, &a.Ticket) {
		return zero, empty, c.Denied
	}
	return a, notify.Envelope{ID: id, Session: a.Ticket.Session, Event: n.event}, nil
}
