package m3flow

import (
	"net/http"
	"strings"
	"unicode"
	"unicode/utf8"

	c "ultratel.local/chat/internal/chatcore"
)

func (api M2API) ServeGroups(w http.ResponseWriter, r *http.Request, ports GroupPorts, load GroupSnapshot) {
	if nilObjectDependency(w) {
		return
	}
	if r == nil || r.URL == nil || r.Method != http.MethodPost || r.URL.RawPath != "" {
		privateRouteMiss(w)
		return
	}
	path := r.URL.Path
	var op string
	switch path {
	case "/v1/groups/create":
		op = "createGroup"
	case "/v1/groups/preview":
		op = "previewGroup"
	case "/v1/groups/join":
		op = "joinGroup"
	case "/v1/groups/change":
		op = "groupAction"
	default:
		privateRouteMiss(w)
		return
	}
	ctx := r.Context()
	if ctx.Err() != nil || nilObjectDependency(api.Authority) {
		privateReply(w, r, nil, c.Unavailable)
		return
	}
	ticket, key, body, err := api.verifyPrivate(r, http.MethodPost, path, op != "previewGroup")
	if err != nil {
		privateReply(w, r, nil, err)
		return
	}
	const maxSafe = 9007199254740991
	clean := func(s string) bool {
		return s != "" && utf8.ValidString(s) && strings.TrimSpace(s) == s && strings.IndexFunc(s, unicode.IsControl) < 0
	}
	if op == "previewGroup" {
		in, err := parseGroupInput(op, body)
		if err != nil {
			privateReply(w, r, nil, err)
			return
		}
		card, err := api.PreviewGroup(ctx, ticket, in.Group, in.Invitation, load)
		if err != nil {
			privateReply(w, r, nil, err)
			return
		}
		if !clean(card.Profile) || card.Version == 0 || card.Version > maxSafe {
			privateReply(w, r, nil, c.Unavailable)
			return
		}
		privateReply(w, r, map[string]any{"preview": card.Profile, "version": card.Version}, nil)
		return
	}
	receipt, state, err := api.commitGroup(ctx, ticket, key, op, body, ports)
	if err != nil {
		privateReply(w, r, nil, err)
		return
	}
	if _, err := privateReceipt(receipt); err != nil || !clean(receipt.Subject) || !clean(receipt.EventID) || receipt.Seq == 0 || receipt.Seq > maxSafe {
		privateReply(w, r, nil, c.Unavailable)
		return
	}
	var out map[string]any
	switch op {
	case "createGroup":
		if receipt.Revision == 1 {
			out = map[string]any{"group": receipt.Subject, "version": receipt.Revision}
		}
	case "joinGroup":
		if validGroupJoinStatus(state) {
			out = map[string]any{"receipt": receipt.EventID, "state": state}
		}
	case "groupAction":
		out = map[string]any{"receipt": receipt.EventID, "version": receipt.Revision}
	}
	privateReply(w, r, out, nil)
}
