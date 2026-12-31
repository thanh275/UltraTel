package m3flow

import (
	"context"
	"database/sql"
	"encoding/json"
	"reflect"
	"time"

	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
	"ultratel.local/chat/internal/media"
	"ultratel.local/chat/internal/messages"
)

type objectWindow struct {
	Room, Category            string
	Revision, Through, Before uint64
}

type projectedAttachment struct {
	ID, Body, Kind, Reference string
	Author                    c.Key
	Seq, Version              uint64
}
type attachmentPage struct {
	Window  objectWindow
	Entries []projectedAttachment
}

func projectedAttachments(entries []media.Entry) []projectedAttachment {
	out := make([]projectedAttachment, 0, len(entries))
	for _, entry := range entries {
		m := entry.Item
		out = append(out, projectedAttachment{m.ID, m.Body, m.Kind, entry.Reference, m.Author, m.Seq, m.Version})
	}
	return out
}

func linkHandle(m messages.Message) string {
	key, _ := json.Marshal([]any{m.Room, m.ID, m.ContentSince})
	return string(key)
}

// StageLink is only for the trusted content classifier. It marks an
// exact sealed text revision. No URL, remote lookup or preview text enters SQL.
func (v *SQLObjects) StageLink(ctx context.Context, tx *sql.Tx, a c.Actor, room, id string, content c.Sealed) error {
	fresh, err := v.check(ctx, tx, a)
	if err != nil {
		return err
	}
	r, _, err := v.rooms.LockRoom(ctx, tx, fresh.Key(), room)
	if err != nil {
		return err
	}
	m, err := (messages.MessageRows{Ctx: ctx, Tx: tx}).Load(room, id)
	if err != nil || !m.Live(fresh, r) || m.ContentSince == 0 || m.Author != fresh.Key() || m.Kind != "text" ||
		m.Body != content || !content.Bound(m.Author, room, "message") {
		return c.Denied
	}
	if err = v.save(ctx, tx, fresh, "link", linkHandle(m), "", time.Time{}, content); err != nil {
		return err
	}
	final, err := v.check(ctx, tx, fresh)
	if err != nil || !m.Live(final, r) {
		return c.Denied
	}
	return nil
}

func (v *SQLObjects) linked(ctx context.Context, tx *sql.Tx, m messages.Message) (bool, error) {
	var scope, sealed []byte
	key := linkHandle(m)
	err := tx.QueryRowContext(ctx, `SELECT scope_hash,sealed FROM authority.object_artifact
 WHERE environment=$1 AND zone=$2 AND purpose='link' AND handle=$3 AND used_at IS NULL`,
		v.rooms.Environment, v.reads.Zone, key).Scan(&scope, &sealed)
	if err == sql.ErrNoRows {
		return false, nil
	}
	if err != nil {
		return false, c.Unavailable
	}
	var record objectArtifact
	if err = v.reveal(ctx, v.aad("link", key, scope), sealed, &record); err != nil {
		return false, err
	}
	defer clear(record.Value)
	var content c.Sealed
	if record.Event != "" || !record.Until.IsZero() || json.Unmarshal(record.Value, &content) != nil {
		return false, c.Stale
	}
	return content == m.Body && content.Bound(m.Author, m.Room, "message"), nil
}

func attachmentCategory(category, kind string) bool {
	switch category {
	case "visual":
		return kind == "image" || kind == "video"
	case "file", "voice":
		return kind == category
	case "link":
		return kind == "text"
	}
	return false
}

// Scan at most 101 visible positions. The cursor tracks the last scanned
// position even when every projected row is filtered out.
func libraryIDs(ctx context.Context, tx *sql.Tx, w objectWindow, seat c.Seat) ([]string, bool, error) {
	rows, err := tx.QueryContext(ctx, `SELECT id FROM m2.message_rows WHERE room=$1 AND seq<=$2
 AND seq>=$3 AND seq>$4 AND ($5::bigint=0 OR seq<$5) ORDER BY seq DESC LIMIT 101 FOR UPDATE`,
		w.Room, w.Through, seat.HistoryFloor, max(seat.ClearedThrough, seat.Cutover), w.Before)
	if err != nil {
		return nil, false, c.Unavailable
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if rows.Scan(&id) != nil || !libraryIdentifier(id) {
			return nil, false, c.Stale
		}
		ids = append(ids, id)
	}
	if rows.Err() != nil || rows.Close() != nil || ctx.Err() != nil {
		return nil, false, c.Unavailable
	}
	more := len(ids) > 100
	if more {
		ids = ids[:100]
	}
	return ids, more, nil
}

func (v *SQLObjects) window(ctx context.Context, tx *sql.Tx, a c.Actor, w *objectWindow) (LibraryWindow, time.Time, error) {
	var result LibraryWindow
	fail := func(err error) (LibraryWindow, time.Time, error) { return LibraryWindow{}, time.Time{}, err }
	if !libraryIdentifier(w.Room) || w.Before > roomLimit {
		return fail(c.Invalid)
	}
	switch w.Category {
	case "visual", "file", "voice", "link":
	default:
		return fail(c.Invalid)
	}
	lock, err := v.rooms.LockContent(ctx, tx, a, w.Room, "text")
	if err != nil {
		return fail(err)
	}
	r, d := lock.Room, lock.Directory
	if r.Kind == c.Direct {
		peer, ok := r.Peer(a.Key())
		if !ok || d.Blocked(a.Key(), peer) {
			return fail(c.Denied)
		}
	}
	if w.Revision == 0 {
		if w.Before != 0 || w.Through != 0 {
			return fail(c.Denied)
		}
		w.Revision, w.Through = r.Version, lock.Through
	}
	if w.Revision != r.Version || w.Through > lock.Through || w.Before > w.Through {
		return fail(c.Stale)
	}
	ids, more, err := libraryIDs(ctx, tx, *w, r.Members[a.Key()])
	if err != nil {
		return fail(err)
	}
	result = LibraryWindow{Category: w.Category, Before: w.Before, More: more, State: media.Context{Room: r, Directory: d, Members: lock.Group}}
	end := a.At.Add(2 * time.Minute)
	for _, id := range ids {
		m, err := (messages.MessageRows{Ctx: ctx, Tx: tx}).Load(w.Room, id)
		if err != nil || !r.CanSee(a.Key(), m.Seq) {
			return fail(c.Stale)
		}
		// A skipped row contributes only its paging position, never content.
		row := media.Row{Message: messages.Message{Room: m.Room, ID: id, Seq: m.Seq}}
		if attachmentCategory(w.Category, m.Kind) && m.Live(a, r) && !d.Blocked(a.Key(), m.Author) && m.Body.Bound(m.Author, m.Room, "message") {
			if w.Category == "link" {
				yes, err := v.linked(ctx, tx, m)
				if err != nil {
					return fail(err)
				}
				if yes {
					row = media.Row{Message: m, Link: true}
				}
			} else {
				candidate, state, grant, err := v.reads.ResolveRead(ctx, tx, a, w.Room, m.Media.Grant)
				if err != nil && err != c.Denied {
					return fail(err)
				}
				if err == nil {
					if candidate.Message.ID != id || candidate.Message.Seq != m.Seq || state.Room.Version != w.Revision ||
						state.Object.Kind != m.Kind || !reflect.DeepEqual(candidate.Message, m) {
						return fail(c.Stale)
					}
					row = candidate
					end = earlierObjectTime(end, earlierObjectTime(grant.Until, row.Reference.Expires))
				}
			}
			if row.Message.Version != 0 {
				end = earlierObjectTime(end, m.Expires)
			}
		}
		result.Rows = append(result.Rows, row)
	}
	fresh, err := v.check(ctx, tx, a)
	if err != nil || !end.After(fresh.At) {
		return fail(c.Denied)
	}
	return result, end.UTC().Truncate(time.Microsecond), nil
}

func windowKey(ctx context.Context, tx *sql.Tx) (string, error) {
	var key string
	if tx.QueryRowContext(ctx, `SELECT pg_current_xact_id()::text`).Scan(&key) != nil || key == "" {
		return "", c.Unavailable
	}
	return key, nil
}

func (v *SQLObjects) Load(ctx context.Context, tx *sql.Tx, a c.Actor, room, category, cursor string) (LibraryWindow, error) {
	var none LibraryWindow
	current, err := v.check(ctx, tx, a)
	if err != nil {
		return none, err
	}
	w := objectWindow{Room: room, Category: category}
	var cursorUntil time.Time
	if cursor != "" {
		if !libraryIdentifier(cursor) {
			return none, c.Invalid
		}
		cursorUntil, err = v.load(ctx, tx, current, "cursor", cursor, "", &w, true)
		if err != nil || w.Room != room || w.Category != category || w.Before <= 1 || w.Revision == 0 {
			return none, c.Denied
		}
	}
	page, end, err := v.window(ctx, tx, current, &w)
	if err != nil {
		return none, err
	}
	key, err := windowKey(ctx, tx)
	if err != nil {
		return none, err
	}
	end = earlierObjectTime(end, cursorUntil)
	if err = v.save(ctx, tx, current, "window", key, "", end, w); err != nil {
		return none, err
	}
	return page, nil
}

func (v *SQLObjects) Stage(ctx context.Context, tx *sql.Tx, a c.Actor, in LibraryWindow, entries []media.Entry) (string, string, error) {
	fresh, err := v.check(ctx, tx, a)
	if err != nil {
		return "", "", err
	}
	key, err := windowKey(ctx, tx)
	if err != nil {
		return "", "", err
	}
	var w objectWindow
	until, err := v.load(ctx, tx, fresh, "window", key, "", &w, true)
	if err != nil {
		return "", "", err
	}
	current, end, err := v.window(ctx, tx, fresh, &w)
	if err != nil || !reflect.DeepEqual(current, in) {
		return "", "", c.Stale
	}
	projected, err := media.Library(fresh, current.State.Directory, current.State.Room, w.Category, current.Rows, w.Before, 100)
	if err != nil || !reflect.DeepEqual(entries, projected) {
		return "", "", c.Denied
	}
	end = earlierObjectTime(end, until)
	page, err := c.NewEventID()
	if err != nil {
		return "", "", c.Unavailable
	}
	if err = v.save(ctx, tx, fresh, "page", page, "", end, attachmentPage{w, projectedAttachments(projected)}); err != nil {
		return "", "", err
	}
	var next string
	if current.More {
		if len(current.Rows) != 100 {
			return "", "", c.Stale
		}
		w.Before = current.Rows[len(current.Rows)-1].Message.Seq
		next, err = c.NewEventID()
		if err != nil || next == page || w.Before <= 1 {
			return "", "", c.Stale
		}
		if err = v.save(ctx, tx, fresh, "cursor", next, "", end, w); err != nil {
			return "", "", err
		}
	}
	final, err := v.check(ctx, tx, fresh)
	if err != nil || !end.After(final.At) {
		return "", "", c.Denied
	}
	return page, next, nil
}

// TakePage returns a fresh authorized projection, never decrypted message
// bodies or a cached view of reactions, receipts or former membership.
func (v *SQLObjects) TakePage(ctx context.Context, t devices.Ticket, room, category, handle string) ([]media.Entry, error) {
	if !libraryIdentifier(handle) {
		return nil, c.Invalid
	}
	var entries []media.Entry
	err := v.within(ctx, t, func(tx *sql.Tx, a c.Actor) (time.Time, error) {
		var page attachmentPage
		end, err := v.load(ctx, tx, a, "page", handle, "", &page, true)
		w := page.Window
		if err != nil || w.Room != room || w.Category != category || w.Revision == 0 {
			return time.Time{}, c.Denied
		}
		now, limit, err := v.window(ctx, tx, a, &w)
		if err != nil {
			return time.Time{}, err
		}
		entries, err = media.Library(a, now.State.Directory, now.State.Room, category, now.Rows, w.Before, 100)
		if err != nil || !reflect.DeepEqual(page.Entries, projectedAttachments(entries)) {
			return time.Time{}, c.Stale
		}
		return earlierObjectTime(end, limit), nil
	})
	if err != nil {
		return nil, err
	}
	return entries, nil
}
