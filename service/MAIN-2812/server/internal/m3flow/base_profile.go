package m3flow

import (
	"reflect"
	"time"

	c "ultratel.local/chat/internal/chatcore"
	m "ultratel.local/chat/internal/messages"
	p "ultratel.local/chat/internal/profile"
)

// Room may be called before the edit or reaction is known. Give chatflow
// a provisional edit-capable seat. CheckChange must evaluate the exact
// issuer class (or emoji for reactions) before permitting any write.
func baseGroupRoom(x RoomContent, a c.Actor, class string) c.Room {
	if x.Room.Kind != c.Group {
		return x.Room
	}
	if class == "" {
		for _, kind := range []string{"text", "emoji", "link", "image", "video", "file", "voice"} {
			if x.Group.Can(a.Key(), kind, c.Key{}, a.At) {
				class = kind
				break
			}
		}
	}
	return x.Group.Room(class, a.At)
}

func (b *baseTx) content(a c.Actor, id, class string) (RoomContent, error) {
	var none RoomContent
	current, err := b.fresh(a)
	if err != nil {
		return none, err
	}
	x, err := b.service.rooms.LockContent(b.ctx, b.tx, current, id, class)
	if err != nil {
		return none, err
	}
	if x.Room.ID != id || x.Room.Check(a) != nil || x.Policy.Room != id || !x.Directory.Live(a.Key()) {
		return none, c.Denied
	}
	switch x.Room.Kind {
	case c.Group:
		if err = b.service.rooms.authorize(b.ctx, b.tx, a.Key(), id); err != nil {
			return none, err
		}
		x.Room = baseGroupRoom(x, a, class)
	case c.Direct:
		peer, ok := x.Room.Peer(a.Key())
		if x.Route != nil && x.Route.Frozen {
			if x.Route.Peer != a.Key() || ok {
				return none, c.Denied
			}
		} else if !ok || !x.Directory.Live(peer) {
			return none, c.Denied
		}
	case c.Saved:
	default:
		return none, c.Denied
	}
	f, err := b.fresh(a)
	if err != nil {
		return none, err
	}
	if x.Room.Check(f) != nil || !reflect.DeepEqual(x.Room, baseGroupRoom(x, f, class)) {
		return none, c.Stale
	}
	return x, nil
}

func (b *baseTx) Room(a c.Actor, id string) (c.Room, error) {
	x, err := b.content(a, id, "")
	if err != nil {
		return c.Room{}, err
	}
	if b.operation == "preferences" {
		if b.patch != "" && b.patch != id {
			return c.Room{}, c.Stale
		}
		b.patch = id
		b.roomVersion = x.Room.Version
	}
	return x.Room, nil
}

func (b *baseTx) MessageDirectory(a c.Actor, room c.Room) (p.Directory, bool, error) {
	x, err := b.content(a, room.ID, "")
	if err != nil {
		return p.Directory{}, false, err
	}
	if !reflect.DeepEqual(x.Room, room) {
		return p.Directory{}, false, c.Stale
	}
	return x.Directory, false, nil
}

// Require the existing ticket's exact logical reference, physical record
// and grant. This does not issue a grant or extend a read lease.
func (b *baseTx) visible(a c.Actor, x RoomContent, item m.Message) (time.Time, error) {
	var none time.Time
	if item.Policy == 0 || item.Policy > x.Policy.Version || item.ContentSince == 0 || item.ContentSince > item.Version ||
		item.Seq > x.Through || item.Sent.After(a.At) || !item.Live(a, x.Room) ||
		!item.Body.Bound(item.Author, x.Room.ID, "message") || x.Directory.Blocked(a.Key(), item.Author) {
		return none, c.Denied
	}
	switch item.Kind {
	case "image", "video", "voice", "file":
		if item.Media.Grant == "" || item.Media.Object == "" {
			return none, c.Denied
		}
	case "text", "contact", "location", "poll":
		if item.Media != (m.Reference{}) {
			return none, c.Denied
		}
		return item.Expires, b.terminal(item.Expires)
	default:
		return none, c.Denied
	}
	current, err := b.fresh(a)
	if err != nil {
		return none, err
	}
	row, state, grant, err := b.service.objects.reads.ResolveRead(b.ctx, b.tx, current, x.Room.ID, item.Media.Grant)
	if err != nil {
		return none, err
	}
	if !reflect.DeepEqual(row.Message, item) || row.Reference.Message != item.ID || row.Reference.Seq != item.Seq ||
		row.Reference.Object != item.Media.Object || row.Reference.ID != item.Media.Grant ||
		!row.Reference.Expires.Equal(item.Expires.UTC().Truncate(time.Microsecond)) ||
		state.Room.Version != x.Room.Version || state.Object.Kind != item.Kind {
		return none, c.Denied
	}
	f, err := b.fresh(a)
	if err != nil {
		return none, err
	}
	permit, err := Read(f, row, state, grant, 5*time.Minute)
	if err != nil || !permit.Until.UTC().Truncate(time.Microsecond).After(f.At) || !b.service.active(b.ctx) {
		return none, c.Denied
	}
	return earlierObjectTime(item.Expires, permit.Until.UTC().Truncate(time.Microsecond)), nil
}
