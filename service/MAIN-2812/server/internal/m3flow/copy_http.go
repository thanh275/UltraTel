package m3flow

import (
	"encoding/json"
	"net/http"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	c "ultratel.local/chat/internal/chatcore"
)

var copyHTTPID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,256}$`)

func (api M2API) ServeCopy(w http.ResponseWriter, r *http.Request, rows CopyRows) {
	if nilObjectDependency(w) {
		return
	}
	if r == nil || r.URL == nil || r.Method != http.MethodPost || r.URL.RawPath != "" {
		privateRouteMiss(w)
		return
	}
	path := r.URL.Path
	source := strings.TrimSuffix(strings.TrimPrefix(path, "/v1/messages/"), "/copies")
	if !copyHTTPID.MatchString(source) || path != "/v1/messages/"+source+"/copies" {
		privateRouteMiss(w)
		return
	}
	ctx := r.Context()
	if nilObjectDependency(ctx) || ctx.Err() != nil || api.DB == nil ||
		nilObjectDependency(api.Authority) || nilObjectDependency(rows) {
		privateReply(w, r, nil, c.Unavailable)
		return
	}
	ticket, key, body, err := api.verifyPrivate(r, http.MethodPost, path, true)
	if err != nil {
		privateReply(w, r, nil, err)
		return
	}
	fields, err := parseFields(body)
	in := CopyInput{Source: source}
	var clientID string
	if raw, ok := fields["show_author"]; ok {
		if json.Unmarshal(raw, &in.ShowAuthor) != nil {
			privateReply(w, r, nil, c.Invalid)
			return
		}
		delete(fields, "show_author")
	}
	if err != nil || len(fields) != 5 ||
		json.Unmarshal(fields["chat"], &in.Chat) != nil || !copyHTTPID.MatchString(in.Chat) ||
		json.Unmarshal(fields["target"], &in.Target) != nil || !copyHTTPID.MatchString(in.Target) ||
		json.Unmarshal(fields["revision"], &in.Revision) != nil || in.Revision == 0 || in.Revision > 1<<53-1 ||
		json.Unmarshal(fields["client_message_id"], &clientID) != nil || clientID != key || !privateHeaderValid(clientID, 512) ||
		json.Unmarshal(fields["envelope"], &in.Envelope) != nil || !privateHeaderValid(in.Envelope, 512) {
		privateReply(w, r, nil, c.Invalid)
		return
	}
	if ctx.Err() != nil {
		privateReply(w, r, nil, c.Unavailable)
		return
	}
	receipt, err := api.CommitCopy(ctx, ticket, key, in, rows)
	if err != nil {
		privateReply(w, r, nil, err)
		return
	}
	at := receipt.At.UTC()
	if ctx.Err() != nil || receipt.Subject == "" || receipt.Subject == source || !utf8.ValidString(receipt.Subject) ||
		receipt.Revision != 1 || receipt.Seq == 0 || receipt.Seq > 1<<53-1 ||
		at.IsZero() || at.Year() < 1 || at.Year() > 9999 {
		privateReply(w, r, nil, c.Unavailable)
		return
	}
	out, err := privateReceipt(receipt)
	if err != nil {
		privateReply(w, r, nil, err)
		return
	}
	out["message_id"] = receipt.Subject
	out["seq"] = receipt.Seq
	out["sent_at"] = at.Format(time.RFC3339Nano)
	privateReply(w, r, out, nil)
}
