package m3flow

import (
	"context"
	"database/sql"
	"sort"

	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
	"ultratel.local/chat/internal/media"
)

type LibraryWindow struct {
	State    media.Context
	Rows     []media.Row
	Before   uint64
	Category string
	More     bool
}

// LibraryHost operates exclusively in the supplied transaction, without external
// I/O, link fetching or URL disclosure. Load locks current membership and history
// rights and returns the authorized descending sequence window for the exact
// room and category. It validates cursor ownership, session, pin epoch, scope
// and expiry before resolving the exclusive Before boundary.
// Stage stores only the projected entries. When More is true, next must use the
// lowest sequence scanned in Rows, independent of the filtered entry count.
// Both opaque handles must bind the actor, ticket, room version and category.
// Consumption must revalidate the live session, scope and current access rights.
type LibraryHost interface {
	Load(context.Context, *sql.Tx, c.Actor, string, string, string) (LibraryWindow, error)
	Stage(context.Context, *sql.Tx, c.Actor, LibraryWindow, []media.Entry) (page, next string, err error)
}

func libraryIdentifier(s string) bool {
	if len(s) == 0 || len(s) > 256 {
		return false
	}
	for _, ch := range s {
		if !(ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' || ch == '-' || ch == '_' || ch == '.') {
			return false
		}
	}
	return s != "." && s != ".."
}

func (api M2API) ListMedia(ctx context.Context, t devices.Ticket, room, category, cursor string, lib LibraryHost) (map[string]any, error) {
	if api.DB == nil || api.Authority == nil || lib == nil || ctx == nil {
		return nil, c.Unavailable
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !libraryIdentifier(t.Scope.Account) || !libraryIdentifier(t.Scope.Device) || !libraryIdentifier(t.Session) || t.Scope.Generation == 0 || t.Scope.PinEpoch == 0 || t.Epoch == 0 {
		return nil, c.Denied
	}
	if !libraryIdentifier(room) || cursor != "" && !libraryIdentifier(cursor) {
		return nil, c.Invalid
	}
	switch category {
	case "visual", "file", "link", "voice":
	default:
		return nil, c.Invalid
	}

	tx, err := api.DB.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return nil, c.Unavailable
	}
	defer tx.Rollback()
	lock := func() (c.Actor, error) {
		a, err := api.Authority.LockActor(ctx, tx, t)
		if err != nil || a.Ticket != t || a.Authorize() != nil {
			return c.Actor{}, c.Denied
		}
		return a, nil
	}
	a, err := lock()
	if err != nil {
		return nil, err
	}
	w, err := lib.Load(ctx, tx, a, room, category, cursor)
	if err != nil {
		return nil, c.Unavailable
	}
	r := w.State.Room
	if r.ID != room || w.Category != category || (cursor != "") != (w.Before > 0) || len(w.Rows) > 100 || w.More && len(w.Rows) == 0 {
		return nil, c.Stale
	}
	if r.Check(a) != nil || !w.State.Directory.Live(a.Key()) {
		return nil, c.Denied
	}
	version := r.Version
	seat := r.Members[a.Key()]
	w.Rows = append([]media.Row(nil), w.Rows...)
	sort.Slice(w.Rows, func(i, j int) bool { return w.Rows[i].Message.Seq > w.Rows[j].Message.Seq })
	for i, row := range w.Rows {
		msg := row.Message
		if msg.Room != room || !libraryIdentifier(msg.ID) || msg.Seq == 0 || w.Before != 0 && msg.Seq >= w.Before || i > 0 && msg.Seq == w.Rows[i-1].Message.Seq {
			return nil, c.Stale
		}
		if !r.CanSee(a.Key(), msg.Seq) {
			return nil, c.Denied
		}
	}
	if w.More && w.Rows[len(w.Rows)-1].Message.Seq <= 1 {
		return nil, c.Stale
	}
	entries, err := media.Library(a, w.State.Directory, r, category, w.Rows, w.Before, 100)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	page, next, err := lib.Stage(ctx, tx, a, w, entries)
	if err != nil {
		return nil, c.Unavailable
	}
	if !libraryIdentifier(page) || page == cursor || (next != "") != w.More || next != "" && (!libraryIdentifier(next) || next == cursor || next == page) {
		return nil, c.Stale
	}
	current, err := lock()
	if err != nil {
		return nil, err
	}
	if current.At.Before(a.At) || r.Version != version || r.Check(current) != nil || r.Members[current.Key()] != seat || !w.State.Directory.Live(current.Key()) {
		return nil, c.Denied
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, c.Unavailable
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	out := map[string]any{"page": page}
	if next != "" {
		out["next"] = next
	}
	return out, nil
}
