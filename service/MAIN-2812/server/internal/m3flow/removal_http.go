package m3flow

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"regexp"
	"time"

	c "ultratel.local/chat/internal/chatcore"
	flow "ultratel.local/chat/internal/chatflow"
)

var removalPath = regexp.MustCompile(`^/v1/messages/([A-Za-z0-9_-]{1,256})/remove$`)

func (api M2API) ServeRemoval(w http.ResponseWriter, r *http.Request) {
	if r == nil || r.URL == nil || r.Method != http.MethodPost || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery {
		privateRouteMiss(w)
		return
	}
	match := removalPath.FindStringSubmatch(r.URL.Path)
	if match == nil {
		privateRouteMiss(w)
		return
	}
	id := match[1]
	ctx := r.Context()
	if nilObjectDependency(api.Authority) || ctx.Err() != nil {
		privateReply(w, r, nil, c.Unavailable)
		return
	}
	if nilObjectDependency(r.Body) {
		privateReply(w, r, nil, c.Invalid)
		return
	}
	t, key, body, err := api.verifyPrivate(r, http.MethodPost, r.URL.Path, true)
	if err != nil {
		privateReply(w, r, nil, err)
		return
	}
	fields, err := parseFields(body)
	if err != nil || len(fields) != 3 || fields["chat"] == nil || fields["visibility"] == nil || fields["revision"] == nil {
		privateReply(w, r, nil, c.Invalid)
		return
	}
	fields["action"] = json.RawMessage(`"remove"`)
	_, v, canonical, err := fields.decode("messageAction", id, key)
	if err != nil || v.Action != "remove" || v.Revision == 0 || v.Revision >= 9007199254740991 {
		privateReply(w, r, nil, c.Invalid)
		return
	}
	sum := sha256.Sum256(canonical)
	cmd := c.Command{
		Actor:          c.Key{ID: t.Scope.Account, Generation: t.Scope.Generation},
		ID:             key,
		Kind:           "removeMessage",
		Resource:       id,
		ContentBinding: hex.EncodeToString(sum[:]),
	}
	atom := c.SQLAtom{DB: api.DB, Ctx: ctx, Access: api.Authority, Bind: func(tx *sql.Tx, base c.Transaction) c.Transaction {
		if ctx.Err() != nil {
			return nil
		}
		unit, err := api.Authority.OpenM2(ctx, tx)
		if err != nil || nilObjectDependency(unit) || ctx.Err() != nil {
			return nil
		}
		return m2Tx{base, unit}
	}}
	if ctx.Err() != nil {
		privateReply(w, r, nil, c.Unavailable)
		return
	}
	receipt, err := flow.Remove(atom, t, cmd, v.Chat, v.Revision, v.Visibility)
	if ctx.Err() != nil {
		privateReply(w, r, nil, c.Unavailable)
		return
	}
	if err != nil {
		privateReply(w, r, nil, err)
		return
	}
	if receipt.Subject != id || receipt.Revision != v.Revision+1 || receipt.Seq == 0 || receipt.Seq > 9007199254740991 || receipt.At.IsZero() {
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
	out["sent_at"] = receipt.At.UTC().Format(time.RFC3339Nano)
	privateReply(w, r, out, nil)
}
