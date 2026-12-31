package m3flow

import (
	"context"
	"net/http"
	"regexp"

	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
)

type OfficialRows struct {
	Load OfficialSnapshot
	// Project must re-authorize the current scope and issued references,
	// check revocation and validate cursor binding under a fresh lock.
	// It returns one positive canonical revision per reference in input
	// order and an optional opaque continuation cursor.
	Project func(context.Context, devices.Ticket, string, []string) ([]uint64, string, error)
}

var officialTokenPattern = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)

func safeToken(value string) bool {
	return len(value) > 0 && len(value) <= 1024 && officialTokenPattern.MatchString(value)
}

func (api M2API) ServeOfficial(w http.ResponseWriter, r *http.Request, rows OfficialRows) {
	const path = "/v1/alerts/official"
	const maxSafe = 9007199254740991
	if r == nil || r.URL == nil || r.Method != http.MethodGet || r.URL.Path != path {
		privateRouteMiss(w)
		return
	}
	ctx := r.Context()
	if nilObjectDependency(api.Authority) || rows.Load == nil || rows.Project == nil || ctx.Err() != nil {
		privateReply(w, r, nil, c.Unavailable)
		return
	}
	ticket, values, err := api.verifyPage(r, path, "cursor")
	if ctx.Err() != nil {
		privateReply(w, r, nil, c.Unavailable)
		return
	}
	if err != nil {
		privateReply(w, r, nil, err)
		return
	}
	cursor := values.Get("cursor")
	if cursor != "" && !safeToken(cursor) {
		privateReply(w, r, nil, c.Invalid)
		return
	}
	generation := ticket.Scope.Generation
	if generation == 0 || generation > maxSafe || ctx.Err() != nil {
		privateReply(w, r, nil, c.Unavailable)
		return
	}
	refs, err := api.ReadOfficialFeed(ctx, ticket, cursor, rows.Load)
	if ctx.Err() != nil || err != nil || len(refs) > 100 {
		privateReply(w, r, nil, c.Unavailable)
		return
	}
	for _, ref := range refs {
		if !safeToken(ref) {
			privateReply(w, r, nil, c.Unavailable)
			return
		}
	}
	projectRefs := make([]string, len(refs))
	copy(projectRefs, refs)
	if ctx.Err() != nil {
		privateReply(w, r, nil, c.Unavailable)
		return
	}
	revisions, next, err := rows.Project(ctx, ticket, cursor, projectRefs)
	if ctx.Err() != nil || err != nil || len(revisions) != len(refs) ||
		(next != "" && (!safeToken(next) || next == cursor)) {
		privateReply(w, r, nil, c.Unavailable)
		return
	}
	items := make([]map[string]any, len(refs))
	for i, ref := range refs {
		revision := revisions[i]
		if revision == 0 || revision > maxSafe {
			privateReply(w, r, nil, c.Unavailable)
			return
		}
		items[i] = map[string]any{"ref": ref, "revision": revision, "kind": "official"}
	}
	out := map[string]any{"generation": generation, "rows": items, "more": next != ""}
	if next != "" {
		out["cursor"] = next
	}
	if ctx.Err() != nil {
		privateReply(w, r, nil, c.Unavailable)
		return
	}
	privateReply(w, r, out, nil)
}
