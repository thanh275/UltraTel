package m3flow

import (
	"context"
	"database/sql"

	c "ultratel.local/chat/internal/chatcore"
	flow "ultratel.local/chat/internal/chatflow"
	"ultratel.local/chat/internal/devices"
	i "ultratel.local/chat/internal/inbox"
	m "ultratel.local/chat/internal/messages"
)

// The protected renderer presents the exact tuple returned by the route.
// A handle is not a content or attachment grant. It selects one freshly
// reprojected row and is retired in the same transaction as its use.
type ProjectionRequest struct {
	Operation, Room, Ref, Kind, Projection string
	Revision                               uint64
}
type PrivateProjection struct {
	Conversation *i.Row
	Message      *m.View
}

func (PrivateProjection) MarshalJSON() ([]byte, error) { return nil, c.Denied }

func (s inboxImage) inboxBinding(row i.Row) (messagePermit, error) {
	var none messagePermit
	for _, state := range s.states {
		room := state.Source.Room
		if room.ID != row.Room {
			continue
		}
		if room.Kind != row.Kind || room.Version == 0 || row.Revision != state.Source.Flags.Revision {
			return none, c.Stale
		}
		hash, err := messageDigest(row)
		if err != nil {
			return none, err
		}
		// Flag revision can legitimately be zero. Preserve it in the projected
		// row for setFlags while the outer receipt identifies the stored room.
		return messagePermit{Purpose: inboxPurpose, Room: room.ID, View: viewBinding{
			Kind: row.Kind, Subject: room.ID, Revision: room.Version, RoomVersion: room.Version, Image: hash}}, nil
	}
	return none, c.Stale
}

func messageBinding(purpose string, room c.Room, z m.View) (messagePermit, error) {
	if room.ID != z.Room || room.Version == 0 || z.ID == "" || z.Version == 0 || z.Version > roomLimit || !safeToken(z.Kind) {
		return messagePermit{}, c.Stale
	}
	// Reactions use struct keys, so they cannot be encoded as a JSON map.
	var reactions []any
	for _, k := range orderedRoomKeys(z.Reactions) {
		reactions = append(reactions, []any{k, z.Reactions[k]})
	}
	hash, err := messageDigest([]any{z.Room, z.ID, z.Kind, z.Body, z.QuoteSource, z.Excerpt, z.Status, z.Seq, z.Version, z.Sent, z.Expires,
		z.Edited, z.Pinned, z.CanRemoveForAll, z.Author, z.Attribution, z.Readers, reactions})
	if err != nil {
		return messagePermit{}, err
	}
	return messagePermit{Purpose: purpose, Room: z.Room, View: viewBinding{
		Subject: z.ID, Kind: z.Kind, Revision: z.Version, RoomVersion: room.Version, Image: hash}}, nil
}

func (r *messageRead) peekBinding(s inboxImage, id, ref string) (messagePermit, m.View, error) {
	var none messagePermit
	x, ok := s.rooms[id]
	if !ok || !validInboxToken(ref) {
		return none, m.View{}, c.Denied
	}
	var item m.View
	for _, msg := range x.items {
		if msg.Body.Ref != ref || !msg.Live(r.actor, x.room) {
			continue
		}
		if item.ID != "" {
			return none, m.View{}, c.Stale
		}
		item = m.View{Room: id, ID: msg.ID, Body: ref, Kind: msg.Kind, Seq: msg.Seq, Version: msg.Version, Sent: msg.Sent, Expires: msg.Expires}
	}
	p, err := messageBinding(peekPurpose, x.room, item)
	if err != nil {
		return none, m.View{}, err
	}
	p.View.Ref = ref
	return p, item, nil
}

func (r *messageRead) stageView(p messagePermit) (InboxHandle, error) {
	if p.Purpose != peekPurpose {
		ref, err := c.NewEventID()
		if err != nil {
			return InboxHandle{}, err
		}
		p.View.Ref = ref
	}
	if !safeToken(p.View.Ref) || !safeToken(p.View.Kind) || p.View.Revision == 0 || p.View.Revision > roomLimit {
		return InboxHandle{}, c.Stale
	}
	handle, err := r.put(p)
	if err != nil {
		return InboxHandle{}, err
	}
	return InboxHandle{Ref: p.View.Ref, Projection: handle, Kind: p.View.Kind, Revision: p.View.Revision}, nil
}

func (r *messageRead) currentMessage(p messagePermit) (m.View, error) {
	var none m.View
	x, err := r.content(r.actor, p.Room, "")
	if err != nil {
		return none, err
	}
	retained, err := r.retainedClear(x.Room)
	if err != nil {
		return none, err
	}
	if !retained {
		return none, c.Stale
	}
	msg, err := r.rows().Load(p.Room, p.View.Subject)
	if err != nil {
		return none, err
	}
	if msg.Seq > x.Through || msg.Version != p.View.Revision || !msg.Access(r.actor, x.Room) || msg.Sent.After(r.actor.At) {
		return none, c.Stale
	}
	r.capTime(msg.Expires)
	var src m.Message
	if id := msg.Quote.Source; id != "" && msg.Live(r.actor, x.Room) {
		var seq uint64
		err = r.tx.QueryRowContext(r.ctx, `SELECT seq FROM m2.message_rows WHERE room=$1 AND id=$2 FOR SHARE`, p.Room, id).Scan(&seq)
		if err == nil && seq < msg.Seq && x.Room.CanSee(r.actor.Key(), seq) {
			src, err = r.rows().Load(p.Room, id)
			if err != nil {
				return none, err
			}
			if src.Live(r.actor, x.Room) {
				r.capTime(src.Expires)
			}
		} else if err != nil && err != sql.ErrNoRows {
			return none, c.Unavailable
		}
	}
	return m.Project(r.actor, x.Directory, x.Room, msg, &src)
}

func (r *messageRead) project(p messagePermit) (PrivateProjection, error) {
	var out PrivateProjection
	var check messagePermit
	var err error
	switch p.Purpose {
	case inboxPurpose:
		snap, e := r.oneInbox(p)
		if e != nil {
			return out, e
		}
		for _, x := range snap.states {
			if x.Source.Room.ID != p.Room {
				continue
			}
			page, e := flow.ProjectRows(r.actor, snap.directory, []flow.RowState{x}, "", 1)
			if e != nil || len(page.Rows) != 1 {
				return out, c.Stale
			}
			out.Conversation = &page.Rows[0]
			check, err = snap.inboxBinding(*out.Conversation)
			break
		}
	case peekPurpose:
		snap, e := r.inboxImage(p.Room)
		if e != nil {
			return out, e
		}
		refs, e := flow.PeekConversation(r.actor, snap.directory, snap.states[0])
		if e != nil {
			return out, e
		}
		for _, ref := range refs {
			if ref == p.View.Ref {
				var view m.View
				check, view, err = r.peekBinding(snap, p.Room, ref)
				out.Message = &view
				break
			}
		}
	default:
		view, e := r.currentMessage(p)
		if e != nil {
			return out, e
		}
		x, e := r.service.rooms.lock(r.ctx, r.tx, p.Room)
		if e != nil {
			return out, e
		}
		check, err = messageBinding(p.Purpose, x.room, view)
		out.Message = &view
	}
	check.View.Ref = p.View.Ref
	if err != nil || check.Purpose != p.Purpose || check.Room != p.Room || check.View != p.View {
		return PrivateProjection{}, c.Stale
	}
	return out, nil
}

func (v *PrivateMessages) TakeProjection(ctx context.Context, t devices.Ticket, req ProjectionRequest) (PrivateProjection, error) {
	var out PrivateProjection
	var purpose string
	switch req.Operation {
	case "loadInbox":
		purpose = inboxPurpose
	case "peekConversation":
		purpose = peekPurpose
	case "pageHistory":
		purpose = threadPurpose
	case "searchHistory":
		if req.Room == "" {
			purpose = globalPurpose
		} else {
			purpose = searchPurpose
		}
	default:
		return out, c.Invalid
	}
	scoped := purpose != inboxPurpose && purpose != globalPurpose
	if scoped && !historyID.MatchString(req.Room) || !scoped && req.Room != "" || !safeToken(req.Ref) || !safeToken(req.Kind) || req.Revision == 0 {
		return out, c.Invalid
	}
	err := v.within(ctx, t, func(r *messageRead) error {
		p, e := r.permit(req.Projection, purpose, false, true)
		if e != nil {
			return e
		}
		if scoped && req.Room != p.Room || p.View.Ref != req.Ref || p.View.Kind != req.Kind || p.View.Revision != req.Revision {
			return c.Denied
		}
		out, e = r.project(p)
		return e
	})
	if err != nil {
		return PrivateProjection{}, err
	}
	return out, nil
}
