package host

import (
	"context"
	"database/sql"
	"reflect"
	"slices"
	"time"

	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
	"ultratel.local/chat/internal/m3flow"
	"ultratel.local/chat/internal/media"
	"ultratel.local/chat/internal/messages"
	s "ultratel.local/chat/internal/storage"
	inbox "ultratel.local/chat/m5inbox"
	runtime "ultratel.local/chat/m5runtime"
)

// WithRoomSQL is applied to the signed ChatProfile before ChatAcquirer.
// Preserve the private file provider, policy, session, device and RTC gates.
func WithRoomSQL(profile ChatProfile, options RoomSQL) (ChatProfile, error) {
	prepare, provide := profile.Prepare, profile.Provide
	env := profile.Pins.Environment
	if !options.configured() || env != "staging" || profile.Pins.Role != "chat" || prepare == nil || provide == nil || profile.Current == nil || profile.Revoked == nil {
		return ChatProfile{}, errChatUnavailable
	}
	active := func(ctx context.Context) bool {
		select {
		case <-profile.Revoked:
			return false
		default:
			return chatContextLive(ctx)
		}
	}
	live := func(ctx context.Context) bool {
		return active(ctx) && profile.Current() && active(ctx)
	}
	profile.Prepare = func(ctx context.Context, catalog *runtime.CatalogTrust, policy, chat, restricted *sql.DB) (ChatPorts, error) {
		if catalog == nil || policy == nil || chat == nil || restricted == nil || policy == chat || chat == restricted || policy == restricted || !live(ctx) {
			return ChatPorts{}, errChatUnavailable
		}
		ports, err := prepare(ctx, catalog, policy, chat, restricted)
		h := &ports.Host
		services := &h.Services
		delivery := &ports.Rooms
		if err != nil || !live(ctx) || h.Catalog != catalog || h.ChatDB != chat || h.PolicyDB != policy ||
			delivery.Rooms.Primary != restricted || delivery.Rooms.Environment != env || delivery.Objects != nil ||
			services.Lock != nil || ownerNil(services.ObjectHost) || services.Zone != "" || services.Gateway != nil {
			return ports, errChatUnavailable
		}
		writer, err := options.Rows(ctx, chat, env)
		if err != nil {
			return ports, errChatUnavailable
		}
		reader, err := options.Rows(ctx, restricted, env)
		if err != nil {
			return ports, errChatUnavailable
		}
		if services.Private.Copies != nil || options.bindGroups(ctx, chat, env, &services.Private) != nil {
			return ports, errChatUnavailable
		}
		services.Private.Copies = &m3flow.SQLCopies{Rooms: writer}
		replay := h.Replay
		if replay == nil {
			return ports, errChatUnavailable
		}
		physical := options.objects(writer)
		reads := m3flow.ObjectReadRows{Zone: physical.Zone, Lock: physical.LockRead}
		current := func(call context.Context) bool {
			return chatContextLive(call) && live(ctx) && chatContextLive(call)
		}
		h.Replay = func(call context.Context, tx *sql.Tx, a c.Actor, receipt c.Receipt) error {
			if tx == nil || !current(call) {
				return c.Unavailable
			}
			priorActor := a
			priorActor.Registry = a.Registry.Copy()
			if err := replay(call, tx, priorActor, receipt); err != nil {
				return err
			}
			if !current(call) {
				return c.Unavailable
			}
			var err error
			switch receipt.Command.Kind {
			case "publishAttachment":
				err = writer.CheckPublicationReplay(call, tx, a, receipt, reads)
			case "copyMessage":
				err = writer.CheckCopyReplay(call, tx, a, receipt)
			case "createGroup", "groupAction", "joinGroup":
				err = writer.CheckGroupReplay(call, tx, a, receipt)
			default:
				return nil
			}
			if err == nil && !current(call) {
				return c.Unavailable
			}
			return err
		}
		private := options.objects(reader)
		services.Lock = physical.LockRead
		services.ObjectHost = &roomObjectHost{ObjectHost: services.ObjectHost, objects: physical, current: current}
		delivery.Objects = private
		prior := delivery.Current
		delivery.Current = func(call context.Context, t devices.Ticket, k inbox.RoomKey) bool {
			return live(ctx) && chatContextLive(call) && (prior == nil || prior(call, t, k)) && private.Current(call, t, k) && live(ctx) && chatContextLive(call)
		}
		if !live(ctx) {
			return ports, errChatUnavailable
		}
		return ports, nil
	}
	profile.Provide = func(ctx context.Context, catalog *runtime.CatalogTrust, chat *sql.DB) (ChatConnectors, error) {
		if !live(ctx) || catalog == nil || chat == nil {
			return ChatConnectors{}, errChatUnavailable
		}
		connectors, err := provide(ctx, catalog, chat)
		binding := connectors.Files.Config.Binding
		if err != nil || !live(ctx) || binding.Environment != env || binding.Zone != options.Zone || connectors.Files.Approved[env].Zone != options.Zone {
			return connectors, errChatUnavailable
		}
		return connectors, nil
	}
	return profile, nil
}

func (v RoomSQL) objects(rows m3flow.RoomRows) inbox.ObjectAuthority {
	return inbox.ObjectAuthority{RoomAuthority: inbox.RoomAuthority{Rows: rows}, Zone: v.Zone, Seal: v.Object.Seal, Open: v.Object.Open}
}

type roomObjectHost struct {
	m3flow.ObjectHost
	objects inbox.ObjectAuthority
	current func(context.Context) bool
}

// DispatchObject calls Current around provider work, including the final
// receipt lookup. Keep that provider check inside the signed profile lifetime.
func (h *roomObjectHost) Current(ctx context.Context, t devices.Ticket) bool {
	return h.current != nil && h.current(ctx) && h.ObjectHost.Current(ctx, t) && h.current(ctx)
}

// The runtime wraps this adapter in WithFinishGuard. Verified transfer
// completion and the authoritative physical record share the same SQLAtom.
func (h *roomObjectHost) Transfer(ctx context.Context, t devices.Ticket, cmd c.Command, r m3flow.TransferRequest) (m3flow.OpenTransfer, error) {
	want, err := r.Command(t, cmd.ID)
	if err != nil || cmd != want {
		return nil, c.Denied
	}
	if h.current == nil || !h.current(ctx) {
		return nil, c.Unavailable
	}
	open, err := h.ObjectHost.Transfer(ctx, t, cmd, r)
	if err != nil {
		return nil, err
	}
	if open == nil || !h.current(ctx) {
		return nil, c.Unavailable
	}
	if r.Op != "finishObject" {
		return open, nil
	}
	return func(call context.Context, tx *sql.Tx, in m3flow.TransferRequest) (m3flow.TransferTx, error) {
		live := func() bool { return chatContextLive(call) && h.current(ctx) && chatContextLive(call) }
		if !live() || in != r || tx == nil {
			return nil, c.Denied
		}
		inner, err := open(call, tx, in)
		if err != nil {
			return nil, err
		}
		if ownerNil(inner) || !live() {
			return nil, c.Unavailable
		}
		return &roomFinish{ctx: call, live: live, tx: tx, objects: h.objects, inner: inner, cmd: cmd, ticket: t}, nil
	}, nil
}

type roomFinish struct {
	ctx      context.Context
	live     func() bool
	tx       *sql.Tx
	objects  inbox.ObjectAuthority
	inner    m3flow.TransferTx
	cmd      c.Command
	ticket   devices.Ticket
	actor    c.Actor
	prior    s.Object
	evidence s.Evidence
	loaded   bool
}

func (x *roomFinish) LoadTransfer(a c.Actor, cmd c.Command) (m3flow.UploadState, error) {
	if x.inner == nil || x.loaded || cmd != x.cmd || a.Ticket != x.ticket || a.Authorize() != nil || !x.live() {
		return m3flow.UploadState{}, c.Denied
	}
	prior, err := x.inner.LoadTransfer(a, cmd)
	if err != nil {
		return m3flow.UploadState{}, err
	}
	if !x.live() || prior.Media.Object.ID != cmd.Resource || prior.Media.Object.Zone != x.objects.Zone {
		return m3flow.UploadState{}, c.Stale
	}
	x.actor, x.prior, x.evidence, x.loaded = a, prior.Media.Object, prior.Evidence, true
	x.evidence.Parts = slices.Clone(prior.Evidence.Parts)
	return prior, nil
}

func (x *roomFinish) WriteTransfer(out m3flow.Transfer) error {
	if x.inner == nil || !x.loaded || !x.live() {
		return c.Stale
	}
	inner := x.inner
	x.inner = nil
	if err := inner.WriteTransfer(out); err != nil {
		return err
	}
	if !x.live() {
		return c.Unavailable
	}
	if err := x.objects.StoreFinished(x.ctx, x.tx, x.actor, x.prior, x.evidence, out.Object); err != nil {
		return err
	}
	fresh, err := x.objects.Rows.Current(x.ctx, x.tx, x.ticket)
	if err != nil || fresh.Ticket != x.ticket || fresh.At.Before(x.actor.At) || fresh.Authorize() != nil ||
		!x.prior.Expires.After(fresh.At) || !x.live() {
		return c.Denied
	}
	return nil
}

// The upload, quota and publication services retain ownership of their
// holds and writes. Reads, publish and forwarding must see the same finished
// object, and the allocation must come from the canonical room sequencer.
func (h *roomObjectHost) Publication(ctx context.Context, t devices.Ticket, cmd c.Command, p m3flow.Publication) (m3flow.OpenPublication, error) {
	want, err := p.Command(t, cmd.ID)
	if err != nil || want != cmd {
		return nil, c.Denied
	}
	if h.current == nil || !h.current(ctx) {
		return nil, c.Unavailable
	}
	open, err := h.ObjectHost.Publication(ctx, t, cmd, p)
	if err != nil {
		return nil, err
	}
	if open == nil || !h.current(ctx) {
		return nil, c.Unavailable
	}
	return func(call context.Context, tx *sql.Tx, in m3flow.Publication) (media.Tx, error) {
		live := func() bool { return chatContextLive(call) && h.current(ctx) && chatContextLive(call) }
		if !live() || tx == nil || in != p {
			return nil, c.Denied
		}
		inner, err := open(call, tx, in)
		if err != nil {
			return nil, err
		}
		if ownerNil(inner) || !live() {
			return nil, c.Unavailable
		}
		return &roomPublication{ctx: call, live: live, tx: tx, inner: inner, objects: h.objects, ticket: t, cmd: cmd, publication: p}, nil
	}, nil
}

type roomPublication struct {
	ctx         context.Context
	live        func() bool
	tx          *sql.Tx
	inner       media.Tx
	objects     inbox.ObjectAuthority
	ticket      devices.Ticket
	cmd         c.Command
	publication m3flow.Publication
	actor       c.Actor
	state       media.Context
	loaded      bool
}

func (x *roomPublication) canonical(a c.Actor, st media.Context) (media.Context, error) {
	p := x.publication
	var none media.Context
	read, err := x.objects.LockRead(x.ctx, x.tx, a, p.Room, p.Object)
	if err != nil {
		return none, err
	}
	st.Object.Expires = st.Object.Expires.UTC()
	if st.Object != read.Object || st.Zone != read.Zone || st.Room.ID != p.Room || st.Room.Version != p.Version || st.Room.Kind != read.Room.Kind {
		return none, c.Stale
	}
	room, err := x.objects.Rows.LockContent(x.ctx, x.tx, a, p.Room, st.Object.Kind)
	if err != nil {
		return none, err
	}
	if room.Through == 0 || room.Through != st.Allocation.Seq || room.Room.Version != p.Version || room.Policy != st.Chat ||
		room.Policy.EffectiveAfter >= room.Through || room.Policy.Version != st.Allocation.Policy || !room.Room.Members[a.Key()].MaySend {
		return none, c.Denied
	}
	st.Room, st.Members, st.Directory = room.Room, room.Group, room.Directory
	st.Restarted, st.Route = room.Route != nil, room.Route
	if room.Room.Kind == c.Direct {
		peer, ok := room.Room.Peer(a.Key())
		if !ok {
			return none, c.Denied
		}
		st.Destination = peer
	}
	if p.Source != "" {
		if st.Source == nil || st.Source.Reference.ID != p.Source {
			return none, c.Denied
		}
		rows := m3flow.ObjectReadRows{Zone: x.objects.Zone, Lock: x.objects.LockRead}
		src, domain, grant, err := rows.ResolveRead(x.ctx, x.tx, a, st.Source.Room.ID, p.Source)
		if err != nil || src.Message.Version != st.Source.Version || domain.Object != read.Object || src.Message.Kind != st.Object.Kind {
			return none, c.Denied
		}
		st.Source = &media.Source{Room: domain.Room, Message: src.Message, Version: src.Message.Version, Reference: src.Reference, Grant: grant}
	} else if st.Source != nil {
		return none, c.Stale
	}
	return st, nil
}

func (x *roomPublication) LoadMedia(a c.Actor, cmd c.Command) (media.Context, messages.Input, error) {
	if x.inner == nil || x.loaded || cmd != x.cmd || a.Ticket != x.ticket || a.Authorize() != nil || !x.live() {
		return media.Context{}, messages.Input{}, c.Denied
	}
	st, in, err := x.inner.LoadMedia(a, cmd)
	if err != nil {
		return media.Context{}, messages.Input{}, err
	}
	if !x.live() {
		return media.Context{}, messages.Input{}, c.Unavailable
	}
	st, err = x.canonical(a, st)
	if err != nil {
		return media.Context{}, messages.Input{}, err
	}
	if !x.live() {
		return media.Context{}, messages.Input{}, c.Unavailable
	}
	x.actor, x.state, x.loaded = a, st, true
	return st, in, nil
}

func (x *roomPublication) WriteMedia(out media.Commit) error {
	if x.inner == nil || !x.loaded || !x.live() {
		return c.Stale
	}
	inner := x.inner
	x.inner = nil
	a, err := x.current(x.actor, out.Message)
	if err != nil {
		return err
	}
	current, err := x.canonical(a, x.state)
	if err != nil || !reflect.DeepEqual(current, x.state) || !x.live() {
		return c.Stale
	}
	if err := inner.WriteMedia(out); err != nil {
		return err
	}
	if !x.live() {
		return c.Unavailable
	}
	// WriteMedia must stage the publisher's grant in this transaction.
	// The journal is written later, so compare the rows with the commit.
	reads := m3flow.ObjectReadRows{Zone: x.objects.Zone, Lock: x.objects.LockRead}
	row, state, grant, err := reads.ResolveRead(x.ctx, x.tx, a, x.publication.Room, x.state.Ref)
	if err != nil {
		return err
	}
	msg, want := row.Message, out.Message
	if state.Object != x.state.Object || state.Room.Version != x.publication.Version ||
		msg.ID != want.ID || msg.Seq != want.Seq || msg.Version != want.Version ||
		msg.Author != a.Key() || msg.ClientID != x.cmd.ID || msg.Kind != want.Kind ||
		msg.Body != want.Body || msg.Media != want.Media || !msg.Sent.Equal(want.Sent) ||
		!msg.Expires.Equal(want.Expires) || row.Reference.Version != out.Reference.Version ||
		!row.Reference.Expires.Equal(want.Expires.UTC().Truncate(time.Microsecond)) {
		return c.Stale
	}
	fresh, err := x.current(a, msg)
	if err != nil {
		return err
	}
	permit, err := m3flow.Read(fresh, row, state, grant, 5*time.Minute)
	if err != nil || !permit.Until.UTC().Truncate(time.Microsecond).After(fresh.At) || x.ctx.Err() != nil {
		return c.Denied
	}
	return nil
}

func (x *roomPublication) current(prior c.Actor, msg messages.Message) (c.Actor, error) {
	if !x.live() {
		return c.Actor{}, c.Unavailable
	}
	a, err := x.objects.Rows.Current(x.ctx, x.tx, x.ticket)
	st := x.state
	if err != nil || a.Ticket != x.ticket || a.At.Before(prior.At) || a.Authorize() != nil || !x.live() ||
		!st.Hold.Until.After(a.At) || !msg.Live(a, st.Room) || st.Source == nil && !st.Object.Expires.After(a.At) ||
		st.Room.Kind == c.Group && !st.Members.Can(a.Key(), msg.Kind, c.Key{}, a.At) {
		return c.Actor{}, c.Denied
	}
	if src := st.Source; src != nil {
		permit, err := s.AuthorizeObject(a, src.Room, src.Message, src.Reference, src.Grant, st.Object, st.Zone, time.Minute)
		if err != nil || !permit.Until.UTC().Truncate(time.Microsecond).After(a.At) {
			return c.Actor{}, c.Denied
		}
	}
	return a, nil
}
