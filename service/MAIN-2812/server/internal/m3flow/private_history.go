package m3flow

import (
	"context"
	"reflect"

	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
	m "ultratel.local/chat/internal/messages"
	sy "ultratel.local/chat/internal/sync"
)

func historyPurpose(in HistoryInput) (string, error) {
	if in.Limit < 1 || in.Limit > 100 || in.Room != "" && !historyID.MatchString(in.Room) ||
		in.Cursor != "" && !messageToken.MatchString(in.Cursor) {
		return "", c.Invalid
	}
	if !in.Search {
		if in.Room == "" {
			return "", c.Invalid
		}
		return threadPurpose, nil
	}
	if in.Room == "" {
		return globalPurpose, nil
	}
	return searchPurpose, nil
}

type historySnapshot struct {
	purpose  string
	rooms    map[string]c.Room
	catalog  uint64
	snapshot [32]byte
	cur      *sy.Cursor
	global   *sy.GlobalCursor
	window   HistoryWindow
}

// Rebuild a session-bearing in-memory cursor only after opening its
// authenticated boundary and locking the complete relevant catalog.
func (r *messageRead) historySnapshot(in HistoryInput, stage bool) (historySnapshot, error) {
	var none, s historySnapshot
	purpose, err := historyPurpose(in)
	if err != nil {
		return none, err
	}
	s.purpose = purpose
	var pos pageBoundary
	if in.Cursor != "" {
		p, e := r.permit(in.Cursor, purpose, true, stage)
		if e != nil {
			return none, e
		}
		pos = p.Page
		if p.Room != in.Room || pos.Limit != in.Limit || !historyID.MatchString(pos.Anchor) ||
			pos.Version == 0 || pos.Before > roomLimit+1 || in.Room != "" && (pos.Anchor != in.Room || pos.Before == 0) {
			return none, c.Stale
		}
	}
	a, t := r.actor, r.actor.Ticket
	var all messageCatalog
	var items map[string][]m.Message
	var x RoomContent
	if in.Room == "" {
		all, err = r.catalog("")
		if err != nil {
			return none, err
		}
		s.rooms, items = all.history()
		s.catalog, s.snapshot = all.revision(), all.fingerprint
	} else {
		x, err = r.content(a, in.Room, "")
		if err != nil {
			return none, err
		}
		retained, e := r.retainedClear(x.Room)
		if e != nil {
			return none, e
		}
		if !retained {
			return none, c.Stale
		}
		s.rooms = map[string]c.Room{in.Room: x.Room}
	}
	if in.Cursor != "" {
		room, ok := s.rooms[pos.Anchor]
		if !ok || room.Check(a) != nil || room.Version != pos.Version || s.catalog != pos.Catalog || s.snapshot != pos.Snapshot {
			return none, c.Stale
		}
		var within *sy.Cursor
		if pos.Before != 0 {
			within = &sy.Cursor{Viewer: a.Key(), Device: t.Scope.Device, Session: t.Session, Epoch: t.Epoch, Search: in.Search,
				Room: pos.Anchor, RoomVersion: room.Version, Before: pos.Before}
		}
		if in.Room != "" {
			s.cur = within
		} else {
			s.global = &sy.GlobalCursor{Position: sy.Resume{Viewer: a.Key(), Device: t.Scope.Device, Session: t.Session, Epoch: t.Epoch},
				CatalogVersion: s.catalog, Room: pos.Anchor, Within: within}
		}
	}
	if !stage {
		return s, nil
	}
	if in.Room == "" {
		page, e := sy.SearchAll(a, all.directory, s.catalog, s.rooms, items, s.global, in.Limit)
		if e != nil {
			return none, e
		}
		s.window = HistoryWindow{Items: page.Items, Global: page.Next, More: page.More}
	} else {
		// Match SQLHistoryThread, including the spare item and older quote
		// sources. A single chat never requires scanning the global directory.
		rows, e := r.rows().LockPage(a, x.Room, pos.Before, in.Limit)
		if e != nil {
			return none, e
		}
		for _, msg := range rows {
			if msg.Seq > x.Through || msg.Sent.After(a.At) || msg.Version > roomLimit ||
				msg.Live(a, x.Room) && !msg.Body.Bound(msg.Author, x.Room.ID, "message") {
				return none, c.Stale
			}
			// Only a future expiry can change visibility. An expired row
			// skipped by the projector cannot expire an unrelated page.
			// Access includes self-hidden and removed tombstones. The spare
			// cursor row and any older quote sources also fence this transaction.
			if msg.Access(a, x.Room) && msg.Expires.After(a.At) {
				r.capTime(msg.Expires)
			}
		}
		project := sy.Page
		if in.Search {
			project = sy.SearchPage
		}
		page, e := project(a, x.Directory, x.Room, rows, s.cur, in.Limit)
		if e != nil {
			return none, e
		}
		s.window = HistoryWindow{Items: page.Items, Next: page.Next, More: page.More}
		// sync.Page owns the initial 24-hour selection. Age determines
		// where the next page starts, never the right to read an older item.
		// Genuine retention, session and cursor deadlines still apply.
	}
	return s, nil
}

func (v *PrivateMessages) resolveHistory(ctx context.Context, t devices.Ticket, in HistoryInput) (*sy.Cursor, *sy.GlobalCursor, error) {
	if in.Cursor == "" {
		return nil, nil, c.Invalid
	}
	var s historySnapshot
	err := v.within(ctx, t, func(r *messageRead) error {
		var e error
		s, e = r.historySnapshot(in, false)
		return e
	})
	if err != nil {
		return nil, nil, err
	}
	return s.cur, s.global, nil
}

func (s historySnapshot) boundary(in HistoryInput) (messagePermit, error) {
	p := pageBoundary{Limit: in.Limit, Snapshot: s.snapshot, Catalog: s.catalog}
	next := s.window.Next
	if global := s.window.Global; global != nil {
		p.Anchor = global.Room
		next = global.Within
	} else {
		p.Anchor = in.Room
	}
	room, ok := s.rooms[p.Anchor]
	if !ok || room.Version == 0 || !s.window.More {
		return messagePermit{}, c.Stale
	}
	p.Version = room.Version
	if next != nil {
		if next.Room != p.Anchor || next.Before == 0 || next.Before > roomLimit+1 || next.RoomVersion != p.Version || next.Search != in.Search {
			return messagePermit{}, c.Stale
		}
		p.Before = next.Before
	}
	if p.Before == 0 && in.Room != "" || s.cur != nil && p.Before >= s.cur.Before || s.global != nil &&
		(p.Anchor < s.global.Room || p.Anchor == s.global.Room && (p.Before == 0 || s.global.Within != nil && p.Before >= s.global.Within.Before)) {
		return messagePermit{}, c.Stale
	}
	return messagePermit{Purpose: s.purpose, Room: in.Room, Page: p}, nil
}

func (v *PrivateMessages) stageHistory(ctx context.Context, t devices.Ticket, in HistoryInput, want HistoryWindow) ([]HistoryRow, string, error) {
	if _, err := historyPurpose(in); err != nil {
		return nil, "", err
	}
	handles := make([]HistoryRow, 0, in.Limit)
	var next string
	err := v.within(ctx, t, func(r *messageRead) error {
		s, err := r.historySnapshot(in, true)
		if err != nil {
			return err
		}
		if !reflect.DeepEqual(s.window, want) {
			return c.Stale
		}
		for _, item := range s.window.Items {
			permit, e := messageBinding(s.purpose, s.rooms[item.Room], item)
			if e != nil {
				return e
			}
			h, e := r.stageView(permit)
			if e != nil {
				return e
			}
			handles = append(handles, HistoryRow{Ref: h.Ref, Kind: h.Kind, Revision: h.Revision, ProjectionRef: h.Projection})
		}
		if s.window.More {
			boundary, e := s.boundary(in)
			if e != nil {
				return e
			}
			next, e = r.put(boundary)
			if e != nil {
				return e
			}
		}
		return nil
	})
	if err != nil {
		return nil, "", err
	}
	return handles, next, nil
}
