package m3flow

import (
	"encoding/json"
	"net/http"
	"regexp"
	"time"

	c "ultratel.local/chat/internal/chatcore"
)

var conversationPath = regexp.MustCompile(`^/v1/conversations/([A-Za-z0-9_-]{1,256})$`)

func (api M2API) ServeConversation(w http.ResponseWriter, r *http.Request, load ThreadSnapshot, open OpenFlags) {
	if nilObjectDependency(w) {
		return
	}
	if r == nil || r.URL == nil || r.URL.RawPath != "" || (r.Method != http.MethodGet && r.Method != http.MethodPatch) {
		privateRouteMiss(w)
		return
	}
	match := conversationPath.FindStringSubmatch(r.URL.Path)
	if match == nil {
		privateRouteMiss(w)
		return
	}
	id := match[1]
	write := r.Method == http.MethodPatch
	if nilObjectDependency(api.Authority) || api.DB == nil || r.Context().Err() != nil || (write && open == nil) || (!write && load == nil) {
		privateReply(w, r, nil, c.Unavailable)
		return
	}
	ticket, key, body, err := api.verifyPrivate(r, r.Method, match[0], write)
	if err != nil {
		privateReply(w, r, nil, err)
		return
	}
	if !write {
		top, err := api.ReadChatHeader(r.Context(), ticket, id, load)
		if err != nil {
			privateReply(w, r, nil, err)
			return
		}
		switch top.Kind {
		case c.Direct, c.Group, c.Saved, c.Official:
		default:
			privateReply(w, r, nil, c.Unavailable)
			return
		}
		out := map[string]any{"chat": id, "kind": top.Kind, "can_call": top.CanCall}
		if top.Title != "" {
			out["name"] = top.Title
		}
		if top.Avatar != "" {
			out["avatar"] = top.Avatar
		}
		if top.Kind == c.Group && top.Count > 0 {
			out["member_count"] = top.Count
		}
		if top.Online != nil {
			out["online"] = *top.Online
		}
		if top.Last != nil && !top.Last.IsZero() {
			out["last_seen"] = top.Last.UTC().Format(time.RFC3339Nano)
		}
		privateReply(w, r, out, nil)
		return
	}
	fields, err := parseFields(body)
	var action string
	var revision uint64
	if err != nil || len(fields) != 2 || json.Unmarshal(fields["action"], &action) != nil ||
		json.Unmarshal(fields["revision"], &revision) != nil || revision > 9007199254740990 {
		privateReply(w, r, nil, c.Invalid)
		return
	}
	switch action {
	case "pin", "unpin", "read", "unread", "mute", "unmute":
	default:
		privateReply(w, r, nil, c.Invalid)
		return
	}
	receipt, err := api.CommitInboxFlags(r.Context(), ticket, key, id, revision, action, open)
	if err != nil {
		privateReply(w, r, nil, err)
		return
	}
	out, err := privateReceipt(receipt)
	privateReply(w, r, out, err)
}
