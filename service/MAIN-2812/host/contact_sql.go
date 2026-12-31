package host

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"database/sql"
	"slices"
	"strings"
	"time"

	"ultratel.local/chat/internal/alerts"
	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/contacts"
	"ultratel.local/chat/internal/m3flow"
	p "ultratel.local/chat/internal/profile"
	inbox "ultratel.local/chat/m5inbox"
	r "ultratel.local/chat/m5runtime"
)

// ContactSQL comes from the protected staging supervisor, independently of
// the signed release and catalog. Bind acquires only run-scoped authorities
// for this exact primary. Close also owns partially acquired resources.
type ContactSQL struct {
	PermissionPin [ed25519.PublicKeySize]byte
	PermissionTTL time.Duration
	Bind          func(context.Context, string, *sql.DB) (ContactResources, error)
}

// ContactResources reuses one canonical profile, room and ChatNext authority.
// The notice reader locks only canonical alert settings and preserves PIN
// lock. AttachPermission installs a private, signed OS ingestion callback in
// the existing issuer's serializable transaction. It is never a client route.
type ContactResources struct {
	Current           func() bool
	Close             func()
	Acquire           func(context.Context, string, uint32, bool) (RowKey, error)
	SubscriptionKey   func(context.Context, string) ([32]byte, error)
	Directory         r.PhoneDirectory
	People            contacts.PersonStore
	Rooms             contacts.DirectRooms
	Base              m3flow.OpenBaseDomain
	Stream            inbox.ContactStream
	NoticePreferences func(context.Context, *sql.Tx, c.Key) (alerts.Prefs, error)
	AttachPermission  func(func(context.Context, *sql.Tx, contacts.PermissionProof, []byte) error) error
}

// WithContactSQL installs the domain, profile snapshot, registration and
// alert guards before ChatAcquirer constructs the signed process. Prepare
// supplies the other routes and the non-joined alert snapshot. It leaves
// Host.Open, Preferences.Snapshot, Next and Deliveries.Join unbound.
func WithContactSQL(profile ChatProfile, options ContactSQL) (ChatProfile, error) {
	prepare := profile.Prepare
	env := profile.Pins.Environment
	pin := options.PermissionPin
	if env != "staging" || profile.Pins.Role != "chat" || profile.Catalog.Environment != env ||
		prepare == nil || profile.Provide == nil || profile.Revoked == nil || profile.Current == nil ||
		options.Bind == nil || options.PermissionTTL <= 0 || options.PermissionTTL%time.Microsecond != 0 ||
		!validReleaseKey(pin) || bytes.Equal(pin[:], profile.Pins.Key) || bytes.Equal(pin[:], profile.Catalog.Key) {
		return ChatProfile{}, errChatUnavailable
	}
	profile.Pins.Key = slices.Clone(profile.Pins.Key)
	profile.Catalog.Key = slices.Clone(profile.Catalog.Key)
	profile.Prepare = func(life context.Context, catalog *r.CatalogTrust, policy, chat, rooms *sql.DB) (ChatPorts, error) {
		active := func() bool {
			if !chatContextLive(life) {
				return false
			}
			select {
			case <-profile.Revoked:
				return false
			default:
				if !profile.Current() || !chatContextLive(life) {
					return false
				}
				select {
				case <-profile.Revoked:
					return false
				default:
					return true
				}
			}
		}
		if !active() || catalog == nil || chat == nil || policy == nil || rooms == nil || chat == policy || rooms == chat || policy == rooms {
			return ChatPorts{}, errChatUnavailable
		}
		ports, err := prepare(life, catalog, policy, chat, rooms)
		h := &ports.Host
		d := &ports.Deliveries
		private := &h.Services.Private
		if err != nil || !active() || ports.Close == nil || h.Catalog != catalog || h.ChatDB != chat || h.PolicyDB != policy ||
			h.Open != nil || ports.Next != nil || private.Preferences.Snapshot != nil || private.Preferences.Resolve == nil ||
			h.Verify == nil || d.Environment != env || d.Snapshot == nil || d.Join.DB != nil || d.Join.Directory != nil ||
			d.Join.Host != nil || d.Join.Claim != nil || d.Join.Finish != nil || ports.Enrollment.Primary != chat || ports.Enrollment.Environment != env {
			return ports, errChatUnavailable
		}
		bindings, err := options.Bind(life, env, chat)
		closePorts := ports.Close
		ports.Close = func() {
			defer closePorts()
			if bindings.Close != nil {
				bindings.Close()
			}
		}
		current := func() bool { return active() && bindings.Current != nil && bindings.Current() && active() }
		if err != nil || bindings.Close == nil || !current() || bindings.Acquire == nil || bindings.SubscriptionKey == nil ||
			ownerNil(bindings.Directory) || ownerNil(bindings.People) || ownerNil(bindings.Rooms) || bindings.Base == nil ||
			ownerNil(bindings.Stream) || bindings.NoticePreferences == nil || bindings.AttachPermission == nil {
			return ports, errChatUnavailable
		}
		vault, err := NewRowCipher("contacts", current, bindings.Acquire)
		if err != nil || !current() {
			return ports, errChatUnavailable
		}
		repo, err := contacts.OpenRepository(contacts.ContactAuthority{
			Environment: env, Current: current, Vault: vault, People: bindings.People, Actor: inbox.CurrentActor(env),
			PhoneIndex: bindings.Directory.KeyedIndex, SubscriptionKey: bindings.SubscriptionKey,
			PermissionPin: pin, PermissionTTL: options.PermissionTTL,
		})
		if err != nil || !current() {
			return ports, errChatUnavailable
		}
		authority, err := inbox.BindContactAuthority(env, chat, repo, bindings.Rooms, bindings.Stream, current)
		if err != nil || !current() {
			return ports, errChatUnavailable
		}
		enrollment, err := authority.BindEnrollment(ports.Enrollment)
		if err != nil || !current() {
			return ports, errChatUnavailable
		}
		joins := authority.Joins()
		if joins == nil {
			return ports, errChatUnavailable
		}
		h.Open = m3flow.OpenContactDomain(bindings.Base, repo)
		private.Preferences.Snapshot = repo.Profile
		ports.Enrollment = enrollment
		ports.Next = authority.Next
		d.Join = joins.Delivery()
		d.Snapshot = contactAlerts(env, joins, current, bindings.NoticePreferences, d.Snapshot)
		if h.Open == nil || d.Snapshot == nil || d.Join.DB != chat || !current() || bindings.AttachPermission(repo.RecordPermission) != nil || !current() {
			return ports, errChatUnavailable
		}
		return ports, nil
	}
	return profile, nil
}

// contactAlerts runs inside the existing StageWake and checkWake transactions.
// PIN-locked recipients stay locked. Only the normal TargetRows verifier and
// handoff can act on this snapshot. No second dispatch or device lookup.
func contactAlerts(env string, joins *contacts.JoinRows, current func() bool,
	prefs func(context.Context, *sql.Tx, c.Key) (alerts.Prefs, error), other m3flow.AlertSnapshot) m3flow.AlertSnapshot {
	notice := inbox.NoticeActor(env)
	if notice == nil || joins == nil || current == nil || prefs == nil || other == nil {
		return nil
	}
	return func(ctx context.Context, tx *sql.Tx, a c.Actor, id string) (alerts.Target, p.Directory, alerts.Prefs, alerts.Event, error) {
		fail := func(err error) (alerts.Target, p.Directory, alerts.Prefs, alerts.Event, error) {
			if err != c.Denied && err != c.Stale {
				err = c.Unavailable
			}
			return alerts.Target{}, p.Directory{}, alerts.Prefs{}, alerts.Event{}, err
		}
		live := func() bool { return !ownerNil(ctx) && tx != nil && ctx.Err() == nil && current() && ctx.Err() == nil }
		if !live() {
			return fail(c.Unavailable)
		}
		if !strings.HasPrefix(id, "cj_") {
			t, d, v, e, err := other(ctx, tx, a, id)
			if e.Kind == "joined" || strings.HasPrefix(e.ID, "cj_") {
				return fail(c.Denied)
			}
			if !current() || ctx.Err() != nil {
				return fail(c.Unavailable)
			}
			return t, d, v, e, err
		}
		actor, err := notice(ctx, tx, a.Ticket)
		if err != nil || !live() || actor.Ticket != a.Ticket || actor.Key() != a.Key() || actor.At.Before(a.At) {
			return fail(c.Denied)
		}
		d, event, err := joins.JoinedAlert(ctx, tx, actor.Key(), id)
		if err != nil {
			return fail(err)
		}
		if !live() {
			return fail(c.Unavailable)
		}
		v, err := prefs(ctx, tx, actor.Key())
		if err != nil {
			return fail(err)
		}
		if !live() {
			return fail(c.Unavailable)
		}
		if v.Owner != actor.Key() || !v.Contacts {
			return fail(c.Denied)
		}
		// wakeKey and TargetRows use the same exact ticket digest. Target() is
		// only for unlocked interactive operations. Use the notice actor here.
		digest, _, err := wakeKey(env, actor.Ticket, id)
		if err != nil {
			return fail(c.Denied)
		}
		target := alerts.Target{Ticket: actor.Ticket, Environment: env}
		const lookup = `SELECT revision,platform,handle FROM m2.alert_targets
   WHERE ticket_digest=$1 AND environment=$2 FOR UPDATE`
		if !live() {
			return fail(c.Unavailable)
		}
		err = tx.QueryRowContext(ctx, lookup, digest, env).Scan(&target.Revision, &target.Platform, &target.Handle)
		if err == sql.ErrNoRows {
			return fail(c.Denied)
		}
		if err != nil || ctx.Err() != nil || !current() {
			return fail(c.Unavailable)
		}
		if target.Platform != string(actor.Registry.Machines[actor.Ticket.Scope.Device].Info.Platform) || !target.Live(actor) {
			return fail(c.Denied)
		}
		if _, err = alerts.DeliverAlert(actor, target, d, v, event); err != nil {
			return fail(err)
		}
		// Directory data is private to the joined pair. Handoff never receives it.
		pair := p.Directory{People: map[c.Key]p.Person{event.To: d.People[event.To], event.From: d.People[event.From]}}
		if !live() {
			return fail(c.Unavailable)
		}
		return target, pair, v, event, nil
	}
}
