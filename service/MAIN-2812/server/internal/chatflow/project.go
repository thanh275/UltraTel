package chatflow

import (
	"maps"
	"sort"
	n "ultratel.local/chat/internal/alerts"
	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
	i "ultratel.local/chat/internal/inbox"
	m "ultratel.local/chat/internal/messages"
	p "ultratel.local/chat/internal/profile"
	r "ultratel.local/chat/internal/retention"
	s "ultratel.local/chat/internal/sync"
	b "ultratel.local/chat/internal/contacts"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"
)

// A trusted repository supplies a viewer-specific snapshot. A source never gets
// to supply its own preview, draft or unread count. Projection precedes paging.
type RowState struct {
	Source         i.Source
	Preferences    n.Prefs
	Draft          s.Draft
	Messages       []m.Message
	DroppedThrough uint64
}

type InboxReadOperation string

const (
	LoadInboxOp        InboxReadOperation = "loadInbox"
	PeekConversationOp InboxReadOperation = "peekConversation"
)

type InboxReadRequest struct {
	Operation InboxReadOperation
	Room      string
	After     string
	Limit     int
}

type InboxReadResponse struct {
	Page *i.Page
	Refs []string
}

func ReadInbox(a c.Actor, d p.Directory, states []RowState, req InboxReadRequest) (InboxReadResponse, error) {
	if a.Authorize() != nil || !d.Live(a.Key()) {
		return InboxReadResponse{}, c.Denied
	}
	switch req.Operation {
	case LoadInboxOp:
		if req.Room != "" || req.Limit < 1 || req.Limit > 100 {
			return InboxReadResponse{}, c.Invalid
		}
		page, err := ProjectRows(a, d, states, req.After, req.Limit)
		if err != nil {
			return InboxReadResponse{}, err
		}
		return InboxReadResponse{Page: &page}, nil
	case PeekConversationOp:
		if req.Room == "" || req.After != "" || req.Limit != 0 {
			return InboxReadResponse{}, c.Invalid
		}
		var match *RowState
		for idx := range states {
			if states[idx].Source.Room.ID != req.Room {
				continue
			}
			if match != nil {
				return InboxReadResponse{}, c.Stale
			}
			match = &states[idx]
		}
		if match == nil {
			return InboxReadResponse{}, c.Denied
		}
		refs, err := PeekConversation(a, d, *match)
		if err != nil {
			return InboxReadResponse{}, err
		}
		return InboxReadResponse{Refs: refs}, nil
	default:
		return InboxReadResponse{}, c.Invalid
	}
}

func ProjectRows(a c.Actor, d p.Directory, states []RowState, after string, limit int) (i.Page, error) {
	if a.Authorize() != nil || !d.Live(a.Key()) {
		return i.Page{}, c.Denied
	}
	out := make([]i.Source, 0, len(states))
	for _, state := range states {
		src := state.Source
		room := src.Room
		if room.Check(a) != nil || src.Flags.Viewer != a.Key() || src.Flags.Room != room.ID {
			continue
		}
		if state.Preferences.Owner != a.Key() {
			return i.Page{}, c.Stale
		}
		src.Flags.Muted = state.Preferences.ByRoom[room.ID].Active(a.At)
		src.Last = i.PreviewItem{}
		src.Unread = 0
		src.DraftRef = ""
		draft := state.Draft
		if draft.Revision != 0 && draft.Owner == a.Key() && draft.Room == room.ID && draft.Text.Bound(a.Key(), room.ID, "draft_text") && room.Members[a.Key()].MaySend && room.Kind != c.Official {
			src.DraftRef = draft.Text.Ref
		}
		seqs := map[uint64]bool{}
		ids := map[string]bool{}
		for _, item := range state.Messages {
			if item.Hidden[a.Key()] || item.Seq <= state.DroppedThrough || !item.Access(a, room) {
				continue
			}
			if ids[item.ID] || seqs[item.Seq] || !item.Removed && !item.Body.Bound(item.Author, room.ID, "message") {
				return i.Page{}, c.Stale
			}
			ids[item.ID] = true
			seqs[item.Seq] = true
			view, e := m.Project(a, d, room, item, nil)
			if e != nil {
				return i.Page{}, e
			}
			removed := view.Kind == "removed"
			if !removed && view.Author != a.Key() && view.Seq > src.Flags.ReadThrough && item.Receipts[a.Key()] != "read" {
				src.Unread++
			}
			if view.Seq > src.Last.Seq {
				src.Last = i.PreviewItem{Seq: view.Seq, Sender: view.Author, At: view.Sent, Expires: view.Expires, Kind: view.Kind, Status: view.Status, EnvelopeRef: view.Body, Removed: removed}
			}
		}
		if src.Dropped {
			if src.Last.Seq == 0 {
				continue
			}
			src.Dropped = false
		}
		out = append(out, src)
	}
	return i.LoadInbox(a, d, out, after, limit)
}

// PeekConversation returns opaque body references without changing read state.
func PeekConversation(a c.Actor, d p.Directory, state RowState) ([]string, error) {
	room := state.Source.Room
	flags := state.Source.Flags
	if room.Check(a) != nil || !d.Live(a.Key()) || flags.Viewer != a.Key() || flags.Room != room.ID {
		return nil, c.Denied
	}
	if state.Preferences.Owner != a.Key() {
		return nil, c.Stale
	}
	ids := map[string]bool{}
	seqs := map[uint64]bool{}
	var newest [4]uint64
	refs := make([]string, 0, len(newest))
	for _, item := range state.Messages {
		if item.Seq <= state.DroppedThrough || !item.Live(a, room) {
			continue
		}
		if item.ID == "" || ids[item.ID] || seqs[item.Seq] || !item.Body.Bound(item.Author, room.ID, "message") {
			return nil, c.Stale
		}
		ids[item.ID] = true
		seqs[item.Seq] = true
		pos := 0
		for pos < len(refs) && newest[pos] > item.Seq {
			pos++
		}
		if pos == len(newest) {
			continue
		}
		if len(refs) < len(newest) {
			refs = append(refs, "")
		}
		copy(newest[pos+1:], newest[pos:])
		copy(refs[pos+1:], refs[pos:])
		newest[pos] = item.Seq
		refs[pos] = item.Body.Ref
	}
	return refs, nil
}

func Pins(a c.Actor, d p.Directory, room c.Room, items []m.Message) ([]m.View, error) {
	if room.Check(a) != nil || !d.Live(a.Key()) {
		return nil, c.Denied
	}
	out := []m.View{}
	for _, x := range items {
		if !x.Live(a, room) {
			continue
		}
		v, e := m.Project(a, d, room, x, nil)
		if e != nil {
			return nil, e
		}
		if v.Pinned {
			out = append(out, v)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Seq > out[j].Seq })
	return out, nil
}

// Resolve opaque IDs and grants inside the same transaction, never via DTOs.
type Request struct {
	Room             string
	Input            m.Input
	DraftVersion     uint64
	CopyRoom, CopyID string
	CopyVersion      uint64
	ShowAuthor       bool
}
type State struct {
	Directory  p.Directory
	Room       c.Room
	Policy     r.Policy
	Cap        r.Period
	Draft      s.Draft
	Original   *m.Message
	From       c.Room
	Allocation m.Allocation
	EventID    string
}
type Writer interface {
	c.Transaction
	ResolveSend(c.Actor, Request) (State, error)
	StoreSend(m.Message, *s.Draft) error
}

func fanout(d p.Directory, room c.Room, x m.Message, kind string, only c.Key) []c.Change {
	changes := []c.Change{}
	for k := range room.Members {
		if only.Valid() && only != k || !d.Live(k) || !room.CanSee(k, x.Seq) {
			continue
		}
		changes = append(changes, c.Change{Kind: kind, Room: room.ID, Subject: x.ID, Scope: "viewer", Audience: k, Revision: x.Version})
	}
	sort.Slice(changes, func(i, j int) bool { return changes[i].Audience.ID < changes[j].Audience.ID })
	return changes
}
func Send(store c.Atom, t devices.Ticket, cmd c.Command, in Request) (c.Receipt, error) {
	if cmd.Resource != in.Room || cmd.ID != in.Input.ClientID || cmd.Kind != "sendMessage" && cmd.Kind != "copyMessage" {
		return c.Receipt{}, c.Invalid
	}
	copyMode := cmd.Kind == "copyMessage"
	if copyMode && (in.CopyRoom == "" || in.CopyID == "" || in.CopyVersion == 0 || in.DraftVersion != 0) || !copyMode && (in.CopyID != "" || in.CopyRoom != "" || in.ShowAuthor || in.CopyVersion != 0) {
		return c.Receipt{}, c.Invalid
	}
	return c.CommitOnce(store, t, cmd, func(raw c.Transaction, a c.Actor) (c.Receipt, []c.Change, error) {
		tx, ok := raw.(Writer)
		if !ok {
			return c.Receipt{}, nil, c.Unavailable
		}
		// The HTTP adapter may carry opaque refs only. Resolve them after
		// Previous so a retry never needs to mint another envelope.
		if refs, ok := raw.(EnvelopeSource); ok && !copyMode {
			body, err := refs.Envelope(a,in.Room,"message",in.Input.Body.Ref)
			if err != nil { return c.Receipt{},nil,err }
			if body.Ref != in.Input.Body.Ref || !body.Bound(a.Key(),in.Room,"message") { return c.Receipt{},nil,c.Denied }
			in.Input.Body = body
			if in.Input.Quote.Source != "" {
				v, err := refs.Envelope(a,in.Room,"quote",in.Input.Quote.Excerpt.Ref)
				if err != nil { return c.Receipt{},nil,err }
				if v.Ref != in.Input.Quote.Excerpt.Ref || !v.Bound(a.Key(),in.Room,"quote") { return c.Receipt{},nil,c.Denied }
				in.Input.Quote.Excerpt = v
			}
		}
		st, e := tx.ResolveSend(a, in)
		if e != nil {
			return c.Receipt{}, nil, e
		}
		room := st.Room
		alloc := st.Allocation
		if room.ID != in.Room || room.Check(a) != nil || st.EventID == "" || alloc.Policy != st.Policy.Version {
			return c.Receipt{}, nil, c.Stale
		}
		alloc.Expires, e = st.Policy.Expiry(room.ID, alloc.Seq, a.At, st.Cap)
		if e != nil {
			return c.Receipt{}, nil, e
		}
		var msg m.Message
		if copyMode {
			if st.Original == nil || st.Original.ID != in.CopyID || st.From.ID != in.CopyRoom {
				return c.Receipt{}, nil, c.Denied
			}
			msg, e = m.CopyTo(a, st.Directory, st.From, room, *st.Original, in.CopyVersion, in.Input, alloc, in.ShowAuthor)
		} else {
			msg, e = m.ApplyMessage(a, st.Directory, room, in.Input, alloc, st.Original)
		}
		if e != nil {
			return c.Receipt{}, nil, e
		}
		changes := fanout(st.Directory, room, msg, "message.created", c.Key{})
		if len(changes) == 0 {
			return c.Receipt{}, nil, c.Denied
		}
		var next *s.Draft
		if in.DraftVersion != 0 && in.DraftVersion == st.Draft.Revision {
			v, e := s.ClearSentDraft(a, room, st.Draft, in.DraftVersion)
			if e != nil {
				return c.Receipt{}, nil, e
			}
			next = &v
			changes = append(changes, c.Change{Kind: "draft.changed", Room: room.ID, Subject: room.ID, Scope: "self", Audience: a.Key(), Revision: v.Revision})
		}
		if e = tx.StoreSend(msg, next); e != nil {
			return c.Receipt{}, nil, e
		}
		return c.Receipt{EventID: st.EventID, Subject: msg.ID, Seq: msg.Seq, Revision: msg.Version}, changes, nil
	})
}

// The storage adapter must persist marker, affected grants and work queue before
// returning. Re-evaluate all views on read even if asynchronous cleanup lags.
type Deletion interface {
	c.Transaction
	ResolveRemoval(c.Actor, string, string) (p.Directory, c.Room, m.Message, string, error)
	StoreRemoval(m.Message, r.Clean) error
}

func Remove(store c.Atom, t devices.Ticket, cmd c.Command, roomID string, expected uint64, scope string) (c.Receipt, error) {
	if cmd.Kind != "removeMessage" || roomID == "" || expected == 0 || (scope != "self" && scope != "all") {
		return c.Receipt{}, c.Invalid
	}
	return c.CommitOnce(store, t, cmd, func(raw c.Transaction, a c.Actor) (c.Receipt, []c.Change, error) {
		tx, ok := raw.(Deletion)
		if !ok {
			return c.Receipt{}, nil, c.Unavailable
		}
		d, room, item, event, e := tx.ResolveRemoval(a, roomID, cmd.Resource)
		if e != nil {
			return c.Receipt{}, nil, e
		}
		if room.ID != roomID || item.ID != cmd.Resource || !d.Live(a.Key()) || event == "" {
			return c.Receipt{}, nil, c.Denied
		}
		value, clean, e := r.ExpireContent(a, room, item, expected, scope)
		if e != nil {
			return c.Receipt{}, nil, e
		}
		changes := fanout(d, room, value, "message.removed", clean.Marker.Viewer)
		if len(changes) == 0 {
			return c.Receipt{}, nil, c.Denied
		}
		if e = tx.StoreRemoval(value, clean); e != nil {
			return c.Receipt{}, nil, e
		}
		return c.Receipt{Subject: value.ID, Seq: value.Seq, EventID: event, Revision: value.Version}, changes, nil
	})
}

// Swipe/keyboard and preferences share the same authoritative mute. Persist
// both returned records with CAS checks, not as two independent operations.
func Flag(a c.Actor, room c.Room, prev i.Flags, prefs n.Prefs, version, latest uint64, action string) (i.Flags, n.Prefs, error) {
	if prefs.Owner != a.Key() {
		return prev, prefs, c.Denied
	}
	next, e := i.ApplyFlags(a, room, prev, version, action, latest)
	if e != nil {
		return prev, prefs, e
	}
	if action == "mute" || action == "unmute" {
		rev, e := c.Next(prefs.Revision)
		if e != nil {
			return prev, prefs, e
		}
		prefs.Revision = rev
		prefs.ByRoom = maps.Clone(prefs.ByRoom)
		if action == "unmute" {
			delete(prefs.ByRoom, room.ID)
		} else {
			if prefs.ByRoom == nil {
				prefs.ByRoom = map[string]n.Mute{}
			}
			prefs.ByRoom[room.ID] = n.Mute{Forever: true, Mentions: !prefs.MuteDefaultsSet || prefs.AllowMutedMentions, Replies: !prefs.MuteDefaultsSet || prefs.AllowMutedReplies}
		}
	}
	next.Muted = prefs.ByRoom[room.ID].Active(a.At)
	return next, prefs, nil
}

type FlagWriter interface {
	c.Transaction
	// ResolveFlags supplies the authorized snapshot and latest visible sequence from the server.
	ResolveFlags(c.Actor, string) (p.Directory, c.Room, i.Flags, n.Prefs, uint64, string, error)
	// StoreFlags atomically checks both original revisions before persisting either record.
	StoreFlags(flags i.Flags, prefs n.Prefs, flagsRevision, prefsRevision uint64) error
}

func SetFlags(store c.Atom, t devices.Ticket, cmd c.Command, version uint64, action string) (c.Receipt, error) {
	if cmd.Kind != "setFlags" || cmd.ContentBinding == "" {
		return c.Receipt{}, c.Invalid
	}
	switch action {
	case "pin", "unpin", "mute", "unmute", "read", "unread":
	default:
		return c.Receipt{}, c.Invalid
	}
	binding, err := json.Marshal(struct {
		ContentBinding string
		Version        uint64
		Action         string
	}{cmd.ContentBinding, version, action})
	if err != nil {
		return c.Receipt{}, err
	}
	digest := sha256.Sum256(binding)
	cmd.ContentBinding = hex.EncodeToString(digest[:])
	return c.CommitOnce(store, t, cmd, func(raw c.Transaction, a c.Actor) (c.Receipt, []c.Change, error) {
		tx, ok := raw.(FlagWriter)
		if !ok {
			return c.Receipt{}, nil, c.Unavailable
		}
		d, room, prev, prefs, latest, event, e := tx.ResolveFlags(a, cmd.Resource)
		if e != nil {
			return c.Receipt{}, nil, e
		}
		if room.ID != cmd.Resource || !d.Live(a.Key()) || event == "" {
			return c.Receipt{}, nil, c.Denied
		}
		next, updated, e := Flag(a, room, prev, prefs, version, latest, action)
		if e != nil {
			return c.Receipt{}, nil, e
		}
		if e = tx.StoreFlags(next, updated, prev.Revision, prefs.Revision); e != nil {
			return c.Receipt{}, nil, e
		}
		changes := []c.Change{{Kind: "inbox.changed", Room: room.ID, Subject: room.ID, Scope: "self", Audience: a.Key(), Revision: next.Revision}}
		if action == "mute" || action == "unmute" {
			changes = append(changes, c.Change{Kind: "settings.changed", Room: room.ID, Subject: room.ID, Scope: "self", Audience: a.Key(), Revision: updated.Revision})
		}
		return c.Receipt{EventID: event, Subject: room.ID, Seq: next.ReadThrough, Revision: next.Revision}, changes, nil
	})
}

type HistoryDomain interface {
	ResolveRemoval(c.Actor, string, string) (p.Directory, c.Room, m.Message, string, error)
	StoreRemoval(m.Message, r.Clean) error
	ResolveRetention(c.Actor, string) (p.Directory, c.Room, r.Policy, uint64, r.Period, string, error)
	StoreRetention(next r.Policy, expected uint64) error
}

type RetentionLimit struct {
	Max r.Period
}

func (*RetentionLimit) Error() string { return r.OverLimit.Error() }
func (*RetentionLimit) Unwrap() error { return r.OverLimit }

type RetentionWriter interface {
	c.Transaction
	ResolveRetention(c.Actor, string) (p.Directory, c.Room, r.Policy, uint64, r.Period, string, error)
	StoreRetention(next r.Policy, expected uint64) error
}

func retentionChanges(d p.Directory, room c.Room, kind string, revision uint64, viewer c.Key) []c.Change {
	var changes []c.Change
	scope := "viewer"
	if viewer.Valid() {
		scope = "self"
	}
	for k := range room.Members {
		if scope == "self" && k != viewer || !d.Live(k) {
			continue
		}
		if _, active := room.Seat(k); !active {
			continue
		}
		changes = append(changes, c.Change{Kind: kind, Room: room.ID, Subject: room.ID, Audience: k, Scope: scope, Revision: revision})
	}
	sort.Slice(changes, func(i, j int) bool {
		a, b := changes[i].Audience, changes[j].Audience
		if a.ID != b.ID {
			return a.ID < b.ID
		}
		return a.Generation < b.Generation
	})
	return changes
}

func ChangeRetention(store c.Atom, t devices.Ticket, cmd c.Command, expected uint64, value r.Period) (c.Receipt, error) {
	if cmd.Kind != "retentionPolicy" || cmd.ContentBinding == "" {
		return c.Receipt{}, c.Invalid
	}
	binding, err := json.Marshal(struct {
		ContentBinding string
		Version        uint64
		Value          r.Period
	}{cmd.ContentBinding, expected, value})
	if err != nil {
		return c.Receipt{}, err
	}
	digest := sha256.Sum256(binding)
	cmd.ContentBinding = hex.EncodeToString(digest[:])
	return c.CommitOnce(store, t, cmd, func(raw c.Transaction, a c.Actor) (c.Receipt, []c.Change, error) {
		tx, ok := raw.(RetentionWriter)
		if !ok {
			return c.Receipt{}, nil, c.Unavailable
		}
		d, room, prev, latest, cap, event, e := tx.ResolveRetention(a, cmd.Resource)
		if e != nil {
			return c.Receipt{}, nil, e
		}
		if room.ID != cmd.Resource || !d.Live(a.Key()) || event == "" {
			return c.Receipt{}, nil, c.Denied
		}
		next, e := r.SetPolicy(a, room, prev, expected, latest, value, cap)
		if e == r.OverLimit {
			return c.Receipt{}, nil, &RetentionLimit{Max: cap}
		}
		if e != nil {
			return c.Receipt{}, nil, e
		}
		changes := retentionChanges(d, room, "retention.changed", next.Version, c.Key{})
		if len(changes) == 0 {
			return c.Receipt{}, nil, c.Denied
		}
		if e = tx.StoreRetention(next, prev.Version); e != nil {
			return c.Receipt{}, nil, e
		}
		return c.Receipt{Subject: room.ID, EventID: event, Revision: next.Version, Seq: next.EffectiveAfter}, changes, nil
	})
}

type Clearing interface {
	c.Transaction
	ResolveClear(c.Actor, string) (p.Directory, c.Room, uint64, string, error)
	StoreClear(c.Room, r.Clean) error
}

func Clear(store c.Atom, t devices.Ticket, cmd c.Command, version uint64, scope string, drop bool) (c.Receipt, error) {
	if cmd.Kind != "clearHistory" || version == 0 || (scope != "self" && scope != "all") {
		return c.Receipt{}, c.Invalid
	}
	return c.CommitOnce(store, t, cmd, func(raw c.Transaction, a c.Actor) (c.Receipt, []c.Change, error) {
		tx, ok := raw.(Clearing)
		if !ok {
			return c.Receipt{}, nil, c.Unavailable
		}
		d, room, through, event, e := tx.ResolveClear(a, cmd.Resource)
		if e != nil {
			return c.Receipt{}, nil, e
		}
		if room.ID != cmd.Resource || !d.Live(a.Key()) || event == "" {
			return c.Receipt{}, nil, c.Denied
		}
		value, plan, e := r.ClearHistory(a, room, version, through, scope, drop)
		if e != nil {
			return c.Receipt{}, nil, e
		}
		changes := retentionChanges(d, room, "conversation.cleared", value.Version, plan.Marker.Viewer)
		if len(changes) == 0 {
			return c.Receipt{}, nil, c.Denied
		}
		if e = tx.StoreClear(value, plan); e != nil {
			return c.Receipt{}, nil, e
		}
		return c.Receipt{Subject: room.ID, EventID: event, Revision: value.Version, Seq: through}, changes, nil
	})
}

// All methods on a domain lease operate on the same *sql.Tx as the command
// journal. Only authoritative snapshots may supply grants and device handles.
type EnvelopeSource interface {
	Envelope(c.Actor,string,string,string) (c.Sealed,error)
}
type M2Domain interface {
	EnvelopeSource
	Room(c.Actor,string) (c.Room,error)
	Message(c.Actor,string,string) (m.Message,p.Directory,bool,error)
	WriteReceipt(c.Actor,m.Message) error
	// CAS against the expected message version. The adapter must recheck current
	// group rights, session, retention, changed grants and group content class
	// inside the same transaction.
	WriteMessageChange(c.Actor,uint64,m.Message) error
	Draft(c.Actor,string) (s.Draft,error)
	WriteDraft(c.Actor,s.Draft) error
	Selector(c.Actor,b.Selector) (c.Key,p.Directory,error)
	AddressBook(c.Actor,[]string) (b.Book,p.Directory,map[string]c.Key,error)
	// A disabled consent also clears subscriptions in this transaction.
	WriteBook(c.Actor,b.Book,*b.Subscription) error
	Target(c.Actor) (n.Target,error)
	// Verify the issued handle against device, platform and environment.
	WriteTarget(c.Actor,n.Target) error
	Preferences(c.Actor) (n.Prefs,map[string]bool,error)
	WritePreferences(c.Actor,n.Prefs) error
}

type Values struct {
	Chat, Message, Handle, Platform, Environment, Alias, Sealed, Status string
	Envelope, Action, Emoji, Visibility string
	Revision uint64
	Duration r.Period
	Enabled, Explicit bool
	Selector b.Selector
	Numbers []string
	Prefs n.PreferencesInput
}

func Lookup(a c.Actor, repo M2Domain, sel b.Selector) (map[string]any,error) {
	k, dir, err := repo.Selector(a,sel); if err!=nil { return nil,err }
	view,err := b.ResolveContact(a,dir,k,sel); if err!=nil { return nil,err }
	if !k.Valid() || view.Name=="" { return nil,c.Denied }
	out := map[string]any{"profile_ref":k.ID,"name":view.Name}
	for field,value := range map[string]string{"username":view.Username,"phone":view.Phone,"avatar":view.Avatar,"bio":view.Bio,"qr":view.QR} {
		if value!="" { out[field]=value }
	}
	if view.Online!=nil { out["online"]=*view.Online }
	if view.Last!=nil { out["last_seen"]=view.Last.UTC().Format(time.RFC3339Nano) }
	return out,nil
}

func MutateM2(store c.Atom, t devices.Ticket, cmd c.Command, v Values) (c.Receipt,error) {
	return c.CommitOnce(store,t,cmd,func(raw c.Transaction,a c.Actor)(c.Receipt,[]c.Change,error){
		none:=c.Receipt{}
		repo,ok:=raw.(M2Domain); if !ok { return none,nil,c.Unavailable }
		id,err:=c.NewEventID(); if err!=nil { return none,nil,err }
		var revision uint64
		var kind,room string
		switch cmd.Kind {
		case "editMessage","messageAction":
			r,err:=repo.Room(a,v.Chat); if err!=nil { return none,nil,err }
			x,dir,preview,err:=repo.Message(a,v.Chat,cmd.Resource); if err!=nil { return none,nil,err }
			if preview || r.ID!=v.Chat || x.Room!=r.ID || x.ID!=cmd.Resource || !dir.Live(a.Key()) || !dir.Live(x.Author) || !x.Live(a,r) { return none,nil,c.Denied }
			if v.Revision!=x.Version { return none,nil,c.Stale }
			var out m.Message
			var only c.Key
			if cmd.Kind=="editMessage" {
				body,e:=repo.Envelope(a,r.ID,"message",v.Envelope); if e!=nil { return none,nil,e }
				if body.Ref!=v.Envelope || !body.Bound(a.Key(),r.ID,"message") { return none,nil,c.Denied }
				out,err=m.Edit(a,dir,r,x,v.Revision,body)
				kind="message.edited"
			} else {
				out,err=m.Interact(a,dir,r,x,v.Revision,v.Action,v.Emoji,v.Visibility)
				kind="message.changed"
				if (v.Action=="pin" || v.Action=="unpin") && v.Visibility=="self" { only=a.Key() }
			}
			if err!=nil { return none,nil,err }
			changes:=fanout(dir,r,out,kind,only)
			visible:=changes[:0]
			for _,change:=range changes {
				viewer:=change.Audience
				if only.Valid() && viewer!=only || out.Hidden[viewer] || viewer!=a.Key() && (dir.Blocked(a.Key(),viewer) || dir.Blocked(out.Author,viewer)) { continue }
				visible=append(visible,change)
			}
			if len(visible)==0 { return none,nil,c.Denied }
			if err=repo.WriteMessageChange(a,x.Version,out); err!=nil { return none,nil,err }
			return c.Receipt{EventID:id,Subject:out.ID,Seq:out.Seq,Revision:out.Version},visible,nil
		case "messageReceipt":
			r,err:=repo.Room(a,v.Chat); if err!=nil { return none,nil,err }
			x,dir,preview,err:=repo.Message(a,v.Chat,cmd.Resource); if err!=nil { return none,nil,err }
			if x.ID!=cmd.Resource || r.ID!=v.Chat || !dir.Live(a.Key()) || !dir.Live(x.Author) { return none,nil,c.Denied }
			out,err:=m.Acknowledge(a,dir,r,x,v.Revision,v.Status,preview); if err!=nil { return none,nil,err }
			if out.Version!=x.Version {
				if err=repo.WriteReceipt(a,out); err!=nil { return none,nil,err }
			}
			// Do not broadcast a reader's identity or report read to unrelated seats.
			changes:=fanout(dir,r,out,"read.changed",out.Author)
			if len(changes)==0 { return none,nil,c.Denied }
			return c.Receipt{EventID:id,Subject:out.ID,Seq:out.Seq,Revision:out.Version},changes,nil
		case "saveDraft":
			r,err:=repo.Room(a,cmd.Resource); if err!=nil { return none,nil,err }
			if r.ID!=cmd.Resource { return none,nil,c.Denied }
			old,err:=repo.Draft(a,r.ID); if err!=nil { return none,nil,err }
			var body c.Sealed
			if v.Sealed!="" {
				body,err=repo.Envelope(a,r.ID,"draft_text",v.Sealed); if err!=nil { return none,nil,err }
				if body.Ref!=v.Sealed { return none,nil,c.Denied }
			}
			out,err:=s.SaveDraft(a,r,old,v.Revision,body); if err!=nil { return none,nil,err }
			if err=repo.WriteDraft(a,out); err!=nil { return none,nil,err }
			kind,room,revision="draft.changed",r.ID,out.Revision
		case "contactConsent","syncContacts","putContact":
			book,dir,numbers,err:=repo.AddressBook(a,v.Numbers); if err!=nil { return none,nil,err }
			if book.Consent.Owner!=a.Key() || !dir.Live(a.Key()) { return none,nil,c.Denied }
			var subscription *b.Subscription
			switch cmd.Kind {
			case "contactConsent":
				book.Consent,err=b.SetConsent(a,book.Consent,v.Revision,v.Enabled,v.Explicit)
				kind,revision="consent.changed",book.Consent.Version
			case "syncContacts":
				var sub b.Subscription
				book,sub,err=b.SyncContacts(a,dir,book,v.Revision,v.Numbers,numbers)
				kind,revision,subscription="contact.changed",sub.Version,&sub
			case "putContact":
				k,current,e:=repo.Selector(a,v.Selector); if e!=nil { return none,nil,e }
				if !k.Valid() || k.ID!=cmd.Resource { return none,nil,c.Denied }
				var alias c.Sealed
				if v.Alias!="" {
					alias,e=repo.Envelope(a,k.ID,"alias",v.Alias); if e!=nil { return none,nil,e }
					if alias.Ref!=v.Alias { return none,nil,c.Denied }
				}
				edge,e:=b.AddContact(a,current,k,v.Selector,book.Edges[k],v.Revision,alias); if e!=nil { return none,nil,e }
				book.Edges=maps.Clone(book.Edges); if book.Edges==nil { book.Edges=make(map[c.Key]b.Edge) }
				book.Edges[k]=edge
				kind,revision="contact.changed",edge.Revision
			}
			if err!=nil { return none,nil,err }
			if err=repo.WriteBook(a,book,subscription); err!=nil { return none,nil,err }
		case "bindTarget":
			old,err:=repo.Target(a); if err!=nil { return none,nil,err }
			out,err:=n.BindTarget(a,old,v.Revision,v.Platform,v.Environment,v.Handle,v.Enabled); if err!=nil { return none,nil,err }
			if v.Enabled && !out.Live(a) { return none,nil,c.Denied }
			if err=repo.WriteTarget(a,out); err!=nil { return none,nil,err }
			kind,revision="target.changed",out.Revision
		case "alertSettings":
			old,builtIn,err:=repo.Preferences(a); if err!=nil { return none,nil,err }
			var scope *c.Room
			if v.Chat!="" {
				r,e:=repo.Room(a,v.Chat); if e!=nil { return none,nil,e }
				if r.ID!=v.Chat { return none,nil,c.Denied }; scope=&r
			}
			out,err:=n.SavePreferences(a,old,v.Revision,v.Prefs,builtIn,scope); if err!=nil { return none,nil,err }
			if err=repo.WritePreferences(a,out); err!=nil { return none,nil,err }
			kind,revision="settings.changed",out.Revision
		default: return none,nil,c.Invalid
		}
		return c.Receipt{EventID:id,Subject:cmd.Resource,Revision:revision},[]c.Change{{
			Kind:kind,Room:room,Subject:cmd.Resource,Audience:a.Key(),Scope:"self",Revision:revision}},nil
	})
}

// Each cursor is an opaque handle, not a client-selected offset. No bearer,
// device proof or raw session identifier is persisted in the cursor table.
func PullM2(ctx context.Context, tx *sql.Tx, a c.Actor, repo M2Domain, token string, limit int) (map[string]any,error) {
	if a.Authorize()!=nil || limit<1 || limit>100 { return nil,c.Denied }
	if ctx==nil || tx==nil || repo==nil || ctx.Err()!=nil { return nil,c.Unavailable }
	owner:=a.Key()
	encoded,err:=json.Marshal(a.Ticket); if err!=nil { return nil,c.Unavailable }
	sum:=sha256.Sum256(encoded); scope:=hex.EncodeToString(sum[:])
	var latest,first uint64
	err=tx.QueryRowContext(ctx,`SELECT through FROM m2.streams WHERE owner_id=$1 AND generation=$2`,owner.ID,owner.Generation).Scan(&latest)
	if err!=nil && !errors.Is(err,sql.ErrNoRows) { return nil,c.Unavailable }
	var prev *s.Resume
	var events []s.Event
	rooms:=make(map[string]c.Room)
	if token!="" {
		var pos uint64
		var expires time.Time
		err=tx.QueryRowContext(ctx,`SELECT through,expires FROM m2.cursors WHERE token=$1 AND owner_id=$2 AND generation=$3
			AND scope_digest=$4 FOR UPDATE`,token,owner.ID,owner.Generation,scope).Scan(&pos,&expires)
		if errors.Is(err,sql.ErrNoRows) { return nil,c.Stale }
		if err!=nil { return nil,c.Unavailable }
		if pos>latest { return nil,c.Stale }
		if expires.After(a.At) {
			prev=&s.Resume{Viewer:owner,Device:a.Ticket.Scope.Device,Session:a.Ticket.Session,Epoch:a.Ticket.Epoch,Through:pos}
		}
	}
	if prev!=nil {
		pos:=prev.Through
		rows,e:=tx.QueryContext(ctx,`SELECT seq,event_id,kind,room,subject,revision,message_seq FROM m2.changes
			WHERE owner_id=$1 AND generation=$2 AND seq>$3 AND seq<=$4 ORDER BY seq LIMIT $5`,owner.ID,owner.Generation,pos,latest,limit)
		if e!=nil { return nil,c.Unavailable }
		for rows.Next() {
			x:=s.Event{Owner:owner}
			if e=rows.Scan(&x.Seq,&x.ID,&x.Kind,&x.Room,&x.Subject,&x.Version,&x.MessageSeq); e!=nil { rows.Close(); return nil,c.Unavailable }
			if first==0 { first=x.Seq }
			events=append(events,x)
		}
		if e=rows.Close(); e!=nil || rows.Err()!=nil { return nil,c.Unavailable }
		for _,x:=range events {
			if x.Room=="" || rooms[x.Room].ID!="" { continue }
			r,e:=repo.Room(a,x.Room)
			if errors.Is(e,c.Denied) { continue } // ResumeFromCursor forces a snapshot for inaccessible content.
			if e!=nil { return nil,e }; if r.ID!=x.Room { return nil,c.Stale }; rooms[x.Room]=r
		}
	}
	delta,err:=s.ResumeFromCursor(a,prev,first,latest,events,rooms); if err!=nil { return nil,err }
	out:=make([]map[string]any,0,len(delta.Events))
	for _,v:=range delta.Events {
		x:=map[string]any{"event_id":v.ID,"kind":v.Kind,"seq":v.Seq,"revision":v.Version,"subject":v.Subject}
		if v.Room!="" { x["chat"]=v.Room }; out=append(out,x)
	}
	next,err:=c.NewEventID(); if err!=nil { return nil,err }
	var key string
	err=tx.QueryRowContext(ctx,`INSERT INTO m2.cursors AS p(token,owner_id,generation,scope_digest,through,expires)
		VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT(owner_id,generation,scope_digest,through)
		DO UPDATE SET token=CASE WHEN p.expires<=$7 THEN EXCLUDED.token ELSE p.token END,
		expires=GREATEST(p.expires,EXCLUDED.expires) RETURNING token`,next,owner.ID,owner.Generation,scope,
		delta.Next.Through,a.At.Add(24*time.Hour),a.At).Scan(&key)
	if err!=nil || key=="" { return nil,c.Unavailable }
	return map[string]any{"rows":out,"cursor":key,"generation":owner.Generation,"through":delta.Next.Through,
		"snapshot":delta.Snapshot,"more":delta.More},nil
}
