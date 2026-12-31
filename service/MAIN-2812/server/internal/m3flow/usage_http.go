package m3flow

import (
	"context"
	"database/sql"
	"net/http"

	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
	q "ultratel.local/chat/internal/quota"
)

// UsageSnapshot loads the complete current book and policy from trusted storage
// and locks both through commit.
type UsageSnapshot func(context.Context, *sql.Tx, c.Actor) (q.Book, q.Policy, error)

func (api M2API) ServeUsage(w http.ResponseWriter, r *http.Request, load UsageSnapshot) {
	const path = "/v1/quota/usage"
	if nilObjectDependency(w) {
		return
	}
	if r == nil || r.URL == nil || r.Method != http.MethodPost || r.URL.Path != path {
		privateRouteMiss(w)
		return
	}
	if api.DB == nil || nilObjectDependency(api.Authority) || load == nil || r.Context().Err() != nil {
		privateReply(w, r, nil, c.Unavailable)
		return
	}
	if nilObjectDependency(r.Body) {
		privateReply(w, r, nil, c.Invalid)
		return
	}
	ticket, key, body, err := api.verifyPrivate(r, http.MethodPost, path, false)
	if err != nil {
		privateReply(w, r, nil, err)
		return
	}
	fields, err := parseFields(body)
	if err != nil || len(fields) != 0 || key != "" {
		privateReply(w, r, nil, c.Invalid)
		return
	}
	out, err := api.readUsage(r.Context(), ticket, load)
	privateReply(w, r, out, err)
}

func (api M2API) readUsage(ctx context.Context, t devices.Ticket, load UsageSnapshot) (map[string]any, error) {
	if nilObjectDependency(ctx) || ctx.Err() != nil || api.DB == nil || nilObjectDependency(api.Authority) || load == nil {
		return nil, c.Unavailable
	}
	tx, err := api.DB.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return nil, c.Unavailable
	}
	defer tx.Rollback()

	lock := func() (c.Actor, error) {
		a, err := api.Authority.LockActor(ctx, tx, t)
		if ctx.Err() != nil {
			return c.Actor{}, c.Unavailable
		}
		if err != nil {
			return c.Actor{}, searchWindowError(err)
		}
		if a.Ticket != t || !validSession(a) {
			return c.Actor{}, c.Denied
		}
		return a, nil
	}
	a, err := lock()
	if err != nil {
		return nil, err
	}
	book, p, err := load(ctx, tx, a)
	if ctx.Err() != nil {
		return nil, c.Unavailable
	}
	if err != nil {
		return nil, searchWindowError(err)
	}
	if book.Owner != a.Key() {
		return nil, c.Denied
	}
	if book.Version == 0 || p.Revision == 0 {
		return nil, c.Unavailable
	}
	final, err := lock()
	if err != nil {
		return nil, err
	}
	if final.Key() != a.Key() {
		return nil, c.Denied
	}
	if final.At.Before(a.At) {
		return nil, c.Unavailable
	}
	u, err := book.Usage(final, p)
	if err != nil {
		return nil, searchWindowError(err)
	}
	const maxSafe = 9007199254740991
	if u.Used < 0 || u.Used > maxSafe || u.Held < 0 || u.Held > maxSafe ||
		u.Limit < 0 || u.Limit > maxSafe || u.Revision != book.Version || u.Revision > maxSafe {
		return nil, c.Unavailable
	}
	if ctx.Err() != nil || tx.Commit() != nil || ctx.Err() != nil {
		return nil, c.Unavailable
	}
	return map[string]any{"used": u.Used, "held": u.Held, "limit": u.Limit, "revision": u.Revision}, nil
}
