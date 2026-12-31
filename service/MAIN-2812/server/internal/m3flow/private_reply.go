package m3flow

import (
	"encoding/json"
	"errors"
	"net/http"
	"unicode"
	"unicode/utf8"

	c "ultratel.local/chat/internal/chatcore"
)

func privateWriteJSON(w http.ResponseWriter, status int, body []byte) {
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

func privateReplyError(w http.ResponseWriter, status int) {
	id, err := c.NewEventID()
	if err != nil || id == "" {
		status = http.StatusServiceUnavailable
		id = ""
	}
	body, _ := json.Marshal(map[string]string{
		"code":           http.StatusText(status),
		"correlation_id": id,
	})
	privateWriteJSON(w, status, body)
}

func privateReply(w http.ResponseWriter, r *http.Request, out map[string]any, err error) {
	status := http.StatusServiceUnavailable
	switch {
	case errors.Is(err, c.Denied):
		status = http.StatusForbidden
	case errors.Is(err, c.Stale):
		status = http.StatusConflict
	case errors.Is(err, c.Invalid):
		status = http.StatusUnprocessableEntity
	case err == nil && r != nil && out != nil && r.Context().Err() == nil:
		body, marshalErr := json.Marshal(out)
		if r.Context().Err() == nil && marshalErr == nil && len(body) <= 1<<20 && json.Valid(body) {
			privateWriteJSON(w, http.StatusOK, body)
			return
		}
	}
	privateReplyError(w, status)
}

func privateRouteMiss(w http.ResponseWriter) {
	privateReplyError(w, http.StatusNotFound)
}

func privateReceipt(receipt c.Receipt) (map[string]any, error) {
	if receipt.Revision == 0 || receipt.Revision > 9007199254740991 || !utf8.ValidString(receipt.EventID) {
		return nil, c.Unavailable
	}
	visible := false
	for _, ch := range receipt.EventID {
		if unicode.IsControl(ch) {
			return nil, c.Unavailable
		}
		if unicode.IsGraphic(ch) && !unicode.IsSpace(ch) {
			visible = true
		}
	}
	if !visible {
		return nil, c.Unavailable
	}
	return map[string]any{"revision": receipt.Revision, "event_id": receipt.EventID}, nil
}
