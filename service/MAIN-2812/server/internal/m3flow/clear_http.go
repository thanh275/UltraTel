package m3flow

import (
	"encoding/json"
	"net/http"
	"regexp"

	c "ultratel.local/chat/internal/chatcore"
)

var clearRoute = regexp.MustCompile(`^/v1/conversations/([A-Za-z0-9_-]{1,256})/clear$`)

func (api M2API) ServeClear(w http.ResponseWriter, r *http.Request, open OpenClear) {
	if nilObjectDependency(w) {
		return
	}
	if r == nil || r.URL == nil || r.Method != http.MethodPost || r.URL.RawPath != "" {
		privateRouteMiss(w)
		return
	}
	match := clearRoute.FindStringSubmatch(r.URL.Path)
	if match == nil {
		privateRouteMiss(w)
		return
	}
	ctx := r.Context()
	if nilObjectDependency(ctx) || ctx.Err() != nil || api.DB == nil || nilObjectDependency(api.Authority) || open == nil {
		privateReply(w, r, nil, c.Unavailable)
		return
	}
	if nilObjectDependency(r.Body) {
		privateReply(w, r, nil, c.Invalid)
		return
	}
	ticket, key, body, err := api.verifyPrivate(r, http.MethodPost, match[0], true)
	if err != nil {
		privateReply(w, r, nil, err)
		return
	}
	fields, err := parseFields(body)
	var visibility string
	var dropRow bool
	var revision uint64
	if err != nil || len(fields) != 3 ||
		json.Unmarshal(fields["visibility"], &visibility) != nil || (visibility != "self" && visibility != "all") ||
		json.Unmarshal(fields["drop_row"], &dropRow) != nil ||
		json.Unmarshal(fields["revision"], &revision) != nil || revision == 0 || revision >= 9007199254740991 {
		privateReply(w, r, nil, c.Invalid)
		return
	}
	if ctx.Err() != nil {
		privateReply(w, r, nil, c.Unavailable)
		return
	}
	receipt, err := api.CommitClear(ctx, ticket, key, match[1], revision, visibility, dropRow, open)
	if err != nil {
		privateReply(w, r, nil, err)
		return
	}
	out, err := privateReceipt(receipt)
	privateReply(w, r, out, err)
}
