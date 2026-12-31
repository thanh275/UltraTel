package host

import (
	"context"
	"database/sql"
	"maps"
	"sync/atomic"

	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/m3flow"
	inbox "ultratel.local/chat/m5inbox"
	runtime "ultratel.local/chat/m5runtime"
)

// Install attaches the issuer to the existing protected supervisor. Its
// Close belongs to the original ChatPorts, including partial installations.
// Only the supervisor can supply authenticated tickets and content proofs.
type TransferSQL struct {
	Rooms   RoomSQL
	Install func(context.Context, *TransferIssuer) error
}

type transferBinding struct {
	primary *sql.DB
	catalog *runtime.CatalogTrust
	store   *m3flow.SQLObjects
	live    func(context.Context) bool
	life    context.Context
}

// WithTransferSQL includes WithRoomSQL. Apply once before ChatAcquirer.
// Leave ObjectHost, Lock, Finish, Gateway, Zone and connectors.Finish
// unbound. Keep the independent signed policy, A3 and R2 providers.
func WithTransferSQL(profile ChatProfile, opt TransferSQL) (ChatProfile, error) {
	prepare, provide := profile.Prepare, profile.Provide
	env := profile.Pins.Environment
	rooms := opt.Rooms
	if !rooms.configured() || profile.Current == nil || profile.Revoked == nil || profile.Pins.Role != "chat" ||
		env != "staging" || opt.Install == nil || prepare == nil || provide == nil {
		return ChatProfile{}, errChatUnavailable
	}
	var started, provided atomic.Bool
	var binding atomic.Pointer[transferBinding]
	profile.Prepare = func(ctx context.Context, catalog *runtime.CatalogTrust, policy, primary, restricted *sql.DB) (ChatPorts, error) {
		if !started.CompareAndSwap(false, true) || catalog == nil || primary == nil || restricted == nil || policy == nil ||
			policy == primary || primary == restricted || restricted == policy || !chatContextLive(ctx) {
			return ChatPorts{}, errChatUnavailable
		}
		ports, err := prepare(ctx, catalog, policy, primary, restricted)
		h := &ports.Host
		services := &h.Services
		if err != nil || ports.Close == nil || h.Catalog != catalog || h.PolicyDB != policy || h.ChatDB != primary || h.Replay == nil ||
			services.ObjectHost != nil || services.Finish != nil || services.Lock != nil || services.Gateway != nil || services.Zone != "" {
			return ports, errChatUnavailable
		}
		life, cancel := context.WithCancel(ctx)
		closePorts := ports.Close
		ports.Close = func() { cancel(); closePorts() }
		active := func(call context.Context) bool {
			select {
			case <-profile.Revoked:
				return false
			default:
			}
			return chatContextLive(life) && chatContextLive(call)
		}
		live := func(call context.Context) bool {
			return active(call) && profile.Current() && rooms.Object.live(call) && active(call)
		}
		rows, err := rooms.Rows(life, primary, env)
		if err != nil || !live(ctx) {
			return ports, errChatUnavailable
		}
		physical := rooms.objects(rows)
		reads := m3flow.ObjectReadRows{Zone: physical.Zone, Lock: physical.LockRead}
		store, err := m3flow.NewSQLObjects(rows, reads, rooms.Object.Seal, rooms.Object.Open, live, inbox.ObjectSessionProbe(primary, env))
		if err != nil || !live(ctx) {
			return ports, errChatUnavailable
		}
		services.ObjectHost = store
		if services.Private.Usage == nil {
			services.Private.Usage = store.Usage
		}
		previous := h.Replay
		h.Replay = func(call context.Context, tx *sql.Tx, a c.Actor, receipt c.Receipt) error {
			if tx == nil || !live(call) || a.Authorize() != nil || receipt.Command.Actor != a.Key() {
				return c.Denied
			}
			prior := a
			prior.Registry = a.Registry.Copy()
			if err := previous(call, tx, prior, receipt); err != nil {
				return err
			}
			if !live(call) {
				return c.Unavailable
			}
			switch receipt.Command.Kind {
			case "beginObject", "signPart", "finishObject", "publishAttachment":
				if err := store.CheckObjectReplay(call, tx, a, receipt); err != nil {
					return err
				}
			}
			if !live(call) {
				return c.Unavailable
			}
			return nil
		}
		binding.Store(&transferBinding{primary, catalog, store, live, life})
		return ports, nil
	}
	profile.Provide = func(ctx context.Context, catalog *runtime.CatalogTrust, primary *sql.DB) (ChatConnectors, error) {
		b := binding.Load()
		if b == nil || primary != b.primary || catalog != b.catalog || !provided.CompareAndSwap(false, true) || !b.live(ctx) {
			return ChatConnectors{}, errChatUnavailable
		}
		connectors, err := provide(ctx, catalog, primary)
		files := connectors.Files
		target := files.Config.Binding
		if err != nil || !b.live(ctx) || connectors.Finish != nil || target.Environment != env || target.Zone != rooms.Zone ||
			files.Approved[env].Bucket != target.Bucket || files.Approved[env].Zone != target.Zone ||
			files.Acquire == nil || files.Config.Current == nil || files.Config.Fetch == nil {
			return connectors, errChatUnavailable
		}
		files.Approved = maps.Clone(files.Approved)
		if _, err = files.open(b.life, env, func() bool { return b.live(b.life) }, false); err != nil || !b.live(ctx) {
			return connectors, errChatUnavailable
		}
		pinned := files
		pinned.Approved = maps.Clone(files.Approved)
		pinned.Acquire = b.pinManifest(files)
		issuer := &TransferIssuer{binding: b, unplanned: files, pinned: pinned}
		if opt.Install(b.life, issuer) != nil || !b.live(ctx) {
			return connectors, errChatUnavailable
		}
		connectors.Files = pinned
		connectors.Finish = b.store.FinishSnapshot
		return connectors, nil
	}
	return WithRoomSQL(profile, rooms)
}
