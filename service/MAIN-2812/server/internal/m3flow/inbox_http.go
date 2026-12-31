package m3flow

import (
	"context"
	"net/http"
	"regexp"
	"strconv"

	c "ultratel.local/chat/internal/chatcore"
	flow "ultratel.local/chat/internal/chatflow"
	"ultratel.local/chat/internal/devices"
)

type InboxHandle struct {
	Ref, Kind, Projection string
	Revision              uint64
}

type InboxRows struct {
	Load InboxSource
	// Resolve validates the snapshot cursor against the viewer, generation and exact live session.
	Resolve func(context.Context, devices.Ticket, string) (string, error)
	// Stage must re-lock and reauthorize the exact rows and session including expiry.
	// Issue only viewer-, generation- and session-scoped opaque projections with
	// trusted store revisions and a cursor bound to the snapshot.
	Stage func(context.Context, devices.Ticket, flow.InboxReadRequest, flow.InboxReadResponse) ([]InboxHandle, string, error)
}

var (
	inboxPreviewPath = regexp.MustCompile(`^/v1/conversations/([A-Za-z0-9_-]{1,256})/preview$`)
	inboxToken       = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)
	inboxDecimal     = regexp.MustCompile(`^[0-9]+$`)
)

func validInboxToken(value string) bool {
	return len(value) <= 1024 && inboxToken.MatchString(value)
}

func (api M2API) ServeInbox(w http.ResponseWriter, r *http.Request, rows InboxRows) {
	if r == nil || r.URL == nil || r.Method != http.MethodGet {
		privateRouteMiss(w)
		return
	}
	path := r.URL.Path
	var req flow.InboxReadRequest
	var allowed []string
	if path == "/v1/conversations" {
		req.Operation = flow.LoadInboxOp
		req.Limit = 50
		allowed = []string{"cursor", "limit"}
	} else if match := inboxPreviewPath.FindStringSubmatch(path); match != nil {
		req.Operation = flow.PeekConversationOp
		req.Room = match[1]
	} else {
		privateRouteMiss(w)
		return
	}
	ctx := r.Context()
	fail := func(err error) { privateReply(w, r, nil, err) }
	if ctx.Err() != nil || nilObjectDependency(api.Authority) || rows.Load == nil || rows.Stage == nil {
		fail(c.Unavailable)
		return
	}
	ticket, query, err := api.verifyPage(r, path, allowed...)
	if err != nil {
		fail(err)
		return
	}
	const maxSafe = 9007199254740991
	generation := ticket.Scope.Generation
	if ctx.Err() != nil || generation == 0 || generation > maxSafe {
		fail(c.Unavailable)
		return
	}
	if raw := query.Get("limit"); raw != "" {
		limit, err := strconv.Atoi(raw)
		if !inboxDecimal.MatchString(raw) || err != nil || limit < 1 || limit > 100 {
			fail(c.Invalid)
			return
		}
		req.Limit = limit
	}
	cursor := query.Get("cursor")
	if cursor != "" {
		if !validInboxToken(cursor) {
			fail(c.Invalid)
			return
		}
		if rows.Resolve == nil || ctx.Err() != nil {
			fail(c.Unavailable)
			return
		}
		req.After, err = rows.Resolve(ctx, ticket, cursor)
		if err != nil {
			fail(err)
			return
		}
		if ctx.Err() != nil || req.After == "" {
			fail(c.Unavailable)
			return
		}
	}
	window, err := api.ReadInboxWindow(ctx, ticket, req, rows.Load)
	if err != nil {
		fail(err)
		return
	}
	// Freeze the expected order and pagination before Stage sees mutable slices.
	preview := req.Operation == flow.PeekConversationOp
	more := false
	var expected []string
	if preview {
		if window.Page != nil || len(window.Refs) > 4 {
			fail(c.Unavailable)
			return
		}
		expected = append([]string(nil), window.Refs...)
	} else {
		if window.Page == nil || len(window.Refs) != 0 || len(window.Page.Rows) > req.Limit {
			fail(c.Unavailable)
			return
		}
		more = window.Page.More
		expected = make([]string, len(window.Page.Rows))
		for i, row := range window.Page.Rows {
			expected[i] = row.Kind
		}
	}
	if ctx.Err() != nil {
		fail(c.Unavailable)
		return
	}
	handles, next, err := rows.Stage(ctx, ticket, req, window)
	if err != nil {
		fail(err)
		return
	}
	if ctx.Err() != nil || len(handles) != len(expected) ||
		(more && (!validInboxToken(next) || next == cursor)) || (!more && next != "") {
		fail(c.Unavailable)
		return
	}
	visible := make([]map[string]any, len(handles))
	seen := make(map[string]bool, len(handles))
	seenProjections := make(map[string]bool, len(handles))
	for i, h := range handles {
		if !validInboxToken(h.Ref) || seen[h.Ref] || !validInboxToken(h.Projection) || seenProjections[h.Projection] ||
			!validInboxToken(h.Kind) || h.Revision == 0 || h.Revision > maxSafe ||
			(preview && h.Ref != expected[i]) || (!preview && h.Kind != expected[i]) {
			fail(c.Unavailable)
			return
		}
		seen[h.Ref] = true
		seenProjections[h.Projection] = true
		visible[i] = map[string]any{
			"ref": h.Ref, "kind": h.Kind, "revision": h.Revision, "projection_ref": h.Projection,
		}
	}
	out := map[string]any{"rows": visible, "generation": generation, "more": more}
	if more {
		out["cursor"] = next
	}
	privateReply(w, r, out, nil)
}
