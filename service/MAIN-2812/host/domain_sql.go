package host

import (
	"context"
	"database/sql"
	"maps"
	"sync/atomic"
	"time"

	n "ultratel.local/chat/internal/alerts"
	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
	"ultratel.local/chat/internal/m3flow"
	r "ultratel.local/chat/internal/retention"
	runtime "ultratel.local/chat/m5runtime"
)

// BaseSQL is supplied only by the signed staging supervisor. HoldTTL,
// default alert policy and the tone catalogue are independent of requests.
// Install attaches the existing trusted classifier and local cleanup worker.
// Close in ContactResources must release even a partially installed issuer.
type BaseSQL struct {
	Transfer TransferSQL
	Contact  ContactSQL
	HoldTTL  time.Duration
	Defaults n.Prefs
	Tones    map[string]bool
	Install  func(context.Context, *DomainIssuer, DomainCleanup) error
}

// Keep this hook with the separate local worker. Its stage callback writes
// only transactional invalidations and must never perform external delivery.
type DomainCleanup func(context.Context, *sql.Tx, func(context.Context, *sql.Tx, r.Clean) error) (bool, error)

type DomainIssuer struct{ base *m3flow.SQLBase }

func (*DomainIssuer) MarshalJSON() ([]byte, error) { return nil, errChatUnavailable }

// Send and Edit are internal issuance hooks. The supervisor must verify the
// ticket, protected ciphertext, actual class and excerpt against the exact
// input and insert the corresponding leases in tx before this call. Roll
// back on any error. No HTTP route or caller-supplied class reaches here.
func (i *DomainIssuer) Send(ctx context.Context, tx *sql.Tx, t devices.Ticket, key string, raw []byte, class string) error {
	if i == nil || i.base == nil {
		return c.Unavailable
	}
	return i.base.StageSend(ctx, tx, t, key, raw, class)
}

func (i *DomainIssuer) Edit(ctx context.Context, tx *sql.Tx, t devices.Ticket, key, id string, raw []byte, class string) error {
	if i == nil || i.base == nil {
		return c.Unavailable
	}
	return i.base.StageEdit(ctx, tx, t, key, id, raw, class)
}

type basePreparation struct {
	db    *sql.DB
	store *m3flow.SQLObjects
}
type domainRun struct {
	base *m3flow.SQLBase
	live func(context.Context) bool
}

// WithBaseSQL includes WithTransferSQL, WithRoomSQL and WithContactSQL.
// Apply once before ChatAcquirer. Leave ContactResources.People, Rooms,
// Base and NoticePreferences plus Private.Flags and the two scoped
// History thread providers open. Upstream inbox and alert snapshots leave
// alert preferences empty or supply the exact authoritative SQL value.
// All other signed session, directory, release and delivery gates remain.
func WithBaseSQL(profile ChatProfile, opt BaseSQL) (ChatProfile, error) {
	return withBaseSQL(profile, opt, nil)
}

// withBaseSQL installs the transfer and base stores once. When registration
// owns contact attachment it receives these same rows before enrollment.
// The independent WithBaseSQL entry point retains its original contact path.
func withBaseSQL(profile ChatProfile, opt BaseSQL, registration func(ChatProfile, ContactSQL) (ChatProfile, error)) (ChatProfile, error) {
	bind := opt.Contact.Bind
	if opt.Install == nil || bind == nil || opt.HoldTTL <= 0 || opt.HoldTTL%time.Microsecond != 0 ||
		opt.Defaults.Owner != (c.Key{}) || opt.Defaults.Revision != 0 || len(opt.Defaults.ByRoom) != 0 ||
		!opt.Tones[opt.Defaults.Ring] || !opt.Tones[opt.Defaults.Tone] {
		return ChatProfile{}, errChatUnavailable
	}
	opt.Defaults.ByRoom = nil
	opt.Tones = maps.Clone(opt.Tones)
	transferred, err := WithTransferSQL(profile, opt.Transfer)
	if err != nil {
		return ChatProfile{}, err
	}
	// WithTransferSQL already owns the single primary, object rows and
	// read authority. Borrow exactly those run-owned objects. Never open a
	// second store or bind a request-provided SQL connection.
	var preparation atomic.Pointer[basePreparation]
	var installed atomic.Pointer[domainRun]
	prepare := transferred.Prepare
	transferred.Prepare = func(ctx context.Context, catalog *runtime.CatalogTrust, policy, chat, restricted *sql.DB) (ChatPorts, error) {
		ports, e := prepare(ctx, catalog, policy, chat, restricted)
		if e != nil {
			return ports, e
		}
		h := &ports.Host
		wrapper, ok := h.Services.ObjectHost.(*roomObjectHost)
		if !ok || wrapper == nil || h.ChatDB != chat || h.Replay == nil || h.Services.Private.Flags != nil ||
			h.Services.Private.History.Thread != nil || h.Services.Private.History.SQLThread != nil || h.Services.Private.Inbox.Load == nil ||
			!chatContextLive(ctx) {
			return ports, errChatUnavailable
		}
		store, ok := wrapper.ObjectHost.(*m3flow.SQLObjects)
		if !ok || store == nil || !preparation.CompareAndSwap(nil, &basePreparation{chat, store}) {
			return ports, errChatUnavailable
		}
		return ports, nil
	}
	opt.Contact.Bind = func(life context.Context, env string, chat *sql.DB) (ContactResources, error) {
		link := preparation.Swap(nil)
		if link == nil || link.db != chat || env != "staging" || !chatContextLive(life) {
			return ContactResources{}, errChatUnavailable
		}
		res, e := bind(life, env, chat)
		if e != nil || res.Current == nil || res.Close == nil || res.Base != nil || res.NoticePreferences != nil ||
			!ownerNil(res.People) || !ownerNil(res.Rooms) {
			return res, errChatUnavailable
		}
		var closed atomic.Bool
		closeResources, current := res.Close, res.Current
		res.Close = func() {
			if closed.CompareAndSwap(false, true) {
				closeResources()
			}
		}
		active := func(call context.Context) bool {
			select {
			case <-profile.Revoked:
				return false
			default:
			}
			return !closed.Load() && chatContextLive(life) && chatContextLive(call)
		}
		live := func(call context.Context) bool { return active(call) && profile.Current() && current() && active(call) }
		if !live(life) {
			return res, errChatUnavailable
		}
		rows, e := opt.Transfer.Rooms.Rows(life, chat, env)
		if e != nil || !live(life) {
			return res, errChatUnavailable
		}
		base, e := m3flow.NewSQLBase(link.store, opt.HoldTTL, opt.Defaults, opt.Tones, live)
		if e != nil || !live(life) || !installed.CompareAndSwap(nil, &domainRun{base, live}) {
			return res, errChatUnavailable
		}
		res.Rooms = rows
		if registration == nil {
			res.People = rows.Directory
		}
		res.Base, res.NoticePreferences = base.Open, base.NoticePreferences
		return res, nil
	}
	attach := registration
	if attach == nil {
		attach = WithContactSQL
	}
	complete, err := attach(transferred, opt.Contact)
	if err != nil {
		return ChatProfile{}, err
	}
	finish := complete.Prepare
	complete.Prepare = func(ctx context.Context, catalog *runtime.CatalogTrust, policy, chat, restricted *sql.DB) (ChatPorts, error) {
		ports, e := finish(ctx, catalog, policy, chat, restricted)
		if e != nil {
			return ports, e
		}
		run := installed.Swap(nil)
		if run == nil || !run.live(ctx) || run.attach(&ports) != nil || !run.live(ctx) ||
			opt.Install(ctx, &DomainIssuer{run.base}, run.base.ApplyCleanup) != nil || !run.live(ctx) {
			return ports, errChatUnavailable
		}
		return ports, nil
	}
	return complete, nil
}
