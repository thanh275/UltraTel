package m3flow

import (
	"context"
	"net/http"
	"regexp"
	"strconv"

	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
	m "ultratel.local/chat/internal/messages"
	sy "ultratel.local/chat/internal/sync"
)

var historyPath = regexp.MustCompile(`^/v1/conversations/([A-Za-z0-9_-]{1,256})/messages$`)
var historyID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,256}$`)

const historyMaxInteger = 9007199254740991

type HistoryInput struct {
	Room   string
	Search bool
	Limit  int
	Cursor string
}

type HistoryWindow struct {
	Items  []m.View
	Next   *sy.Cursor
	Global *sy.GlobalCursor
	More   bool
}

type HistoryRow struct {
	Ref, Kind, ProjectionRef string
	Revision                 uint64
}

// HistoryRows is supplied by the trusted host. Resolve must authenticate the
// opaque cursor against the complete ticket and query, including search mode,
// room and limit, and reject expired or revoked continuations.
// Stage must atomically revalidate fresh authorization, revocation, expiry,
// membership and visibility for the exact ordered projections before storing
// protected handles and, only when More is true, an opaque continuation bound
// to the same ticket and query. Handles must never encode plaintext or raw IDs.
type HistoryRows struct {
	Thread ThreadSnapshot
	// SQLThread provides scoped pages only. If both are installed it takes precedence, without fallback.
	SQLThread OpenDomain
	Catalog   SearchCatalog
	Resolve   func(context.Context, devices.Ticket, HistoryInput) (*sy.Cursor, *sy.GlobalCursor, error)
	Stage     func(context.Context, devices.Ticket, HistoryInput, HistoryWindow) ([]HistoryRow, string, error)
}

func (api M2API) ServeHistory(w http.ResponseWriter, r *http.Request, rows HistoryRows) {
	out, err := api.historyResponse(r, rows)
	privateReply(w, r, out, err)
}

func (api M2API) historyResponse(r *http.Request, rows HistoryRows) (map[string]any, error) {
	if r == nil || r.URL == nil || r.Method != http.MethodGet {
		return nil, c.Invalid
	}
	ctx := r.Context()
	if nilObjectDependency(ctx) || ctx.Err() != nil || api.DB == nil || nilObjectDependency(api.Authority) || rows.Stage == nil {
		return nil, c.Unavailable
	}
	path := r.URL.Path
	input := HistoryInput{Search: path == "/v1/sync/history"}
	allowed := []string{"limit", "cursor"}
	if input.Search {
		allowed = append(allowed, "chat")
	} else {
		match := historyPath.FindStringSubmatch(path)
		if match == nil {
			return nil, c.Invalid
		}
		input.Room = match[1]
	}
	ticket, values, err := api.verifyPage(r, path, allowed...)
	if ctx.Err() != nil {
		return nil, c.Unavailable
	}
	if err != nil {
		return nil, err
	}
	generation := ticket.Scope.Generation
	if generation == 0 || generation > historyMaxInteger {
		return nil, c.Unavailable
	}
	if input.Search {
		input.Room = values.Get("chat")
		if input.Room != "" && !historyID.MatchString(input.Room) {
			return nil, c.Invalid
		}
	}
	limit := values.Get("limit")
	input.Limit, err = strconv.Atoi(limit)
	input.Cursor = values.Get("cursor")
	if err != nil || input.Limit < 1 || input.Limit > 100 || strconv.Itoa(input.Limit) != limit ||
		input.Cursor != "" && !safeToken(input.Cursor) {
		return nil, c.Invalid
	}
	global := input.Room == ""
	if global && rows.Catalog == nil || !global && rows.Thread == nil && rows.SQLThread == nil {
		return nil, c.Unavailable
	}
	var cur *sy.Cursor
	var all *sy.GlobalCursor
	if input.Cursor != "" {
		if rows.Resolve == nil || ctx.Err() != nil {
			return nil, c.Unavailable
		}
		cur, all, err = rows.Resolve(ctx, ticket, input)
		if ctx.Err() != nil {
			return nil, c.Unavailable
		}
		if err != nil {
			return nil, searchWindowError(err)
		}
		if global && (all == nil || cur != nil) || !global && (cur == nil || all != nil) {
			return nil, c.Stale
		}
	}
	if ctx.Err() != nil {
		return nil, c.Unavailable
	}
	var window HistoryWindow
	if global {
		var page sy.GlobalWindow
		page, err = api.SearchWindow(ctx, ticket, rows.Catalog, all, input.Limit)
		window.Items, window.Global, window.More = page.Items, page.Next, page.More
	} else {
		var page sy.Window
		if rows.SQLThread != nil {
			page, err = api.readSQLHistory(ctx, ticket, input, rows.SQLThread, cur)
		} else {
			page, err = api.ReadHistory(ctx, ticket, input.Room, rows.Thread, cur, input.Limit, input.Search)
		}
		window.Items, window.Next, window.More = page.Items, page.Next, page.More
	}
	if ctx.Err() != nil {
		return nil, c.Unavailable
	}
	if err != nil {
		return nil, err
	}
	if len(window.Items) > input.Limit || (window.Next != nil) != (window.More && !global) ||
		(window.Global != nil) != (window.More && global) {
		return nil, c.Unavailable
	}
	expected := make([]HistoryRow, len(window.Items))
	for i, item := range window.Items {
		if item.Version == 0 || item.Version > historyMaxInteger || item.Kind == "" || !global && item.Room != input.Room {
			return nil, c.Unavailable
		}
		expected[i] = HistoryRow{Revision: item.Version, Kind: item.Kind}
	}
	if ctx.Err() != nil {
		return nil, c.Unavailable
	}
	staged, next, err := rows.Stage(ctx, ticket, input, window)
	if ctx.Err() != nil {
		return nil, c.Unavailable
	}
	if err != nil {
		return nil, searchWindowError(err)
	}
	if len(staged) != len(expected) || window.More && (!safeToken(next) || next == input.Cursor) || !window.More && next != "" {
		return nil, c.Unavailable
	}
	result := make([]map[string]any, len(staged))
	refs := make(map[string]bool, len(staged))
	projections := make(map[string]bool, len(staged))
	for i, row := range staged {
		if row.Revision != expected[i].Revision || row.Kind != expected[i].Kind ||
			!safeToken(row.Ref) || refs[row.Ref] || !safeToken(row.ProjectionRef) || projections[row.ProjectionRef] {
			return nil, c.Unavailable
		}
		refs[row.Ref], projections[row.ProjectionRef] = true, true
		result[i] = map[string]any{
			"ref":            row.Ref,
			"revision":       row.Revision,
			"kind":           row.Kind,
			"projection_ref": row.ProjectionRef,
		}
	}
	out := map[string]any{"generation": generation, "more": window.More, "rows": result}
	if window.More {
		out["cursor"] = next
	}
	if ctx.Err() != nil {
		return nil, c.Unavailable
	}
	return out, nil
}
