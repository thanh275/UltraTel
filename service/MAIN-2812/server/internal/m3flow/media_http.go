package m3flow

import (
	"encoding/json"
	"errors"
	"net/http"

	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/quota"
)

type MediaHTTP struct {
	api  M2API
	host ObjectHost
}

var _ http.Handler = (*MediaHTTP)(nil)

func NewMediaHTTP(api M2API, host ObjectHost) (*MediaHTTP, error) {
	authority, ok := api.Authority.(objectReadAuthority)
	if api.DB == nil || !ok || nilObjectDependency(authority.M2Authority) || nilObjectDependency(host) {
		return nil, c.Invalid
	}
	reader, ok := authority.ObjectReader.(boundObjectReader)
	if !ok || reader.gateway == nil || reader.rows.Lock == nil || nilObjectDependency(reader.authority) {
		return nil, c.Invalid
	}
	if authority.Environment() != reader.environment || reader.authority.Environment() != reader.environment ||
		!reader.gateway.BoundFor(reader.environment, reader.rows.Zone) {
		return nil, c.Denied
	}
	return &MediaHTTP{api: api, host: host}, nil
}

func mediaHTTPError(w http.ResponseWriter, err error) {
	status, reason := http.StatusServiceUnavailable, "unavailable"
	switch {
	case errors.Is(err, c.Invalid):
		status, reason = http.StatusUnprocessableEntity, "invalid"
	case errors.Is(err, c.Denied):
		status, reason = http.StatusForbidden, "denied"
	case errors.Is(err, c.Stale):
		status, reason = http.StatusConflict, "stale"
	case errors.Is(err, quota.Insufficient):
		status, reason = http.StatusUnprocessableEntity, "insufficient"
	}
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"reason": reason})
}

func (h *MediaHTTP) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r != nil && r.URL != nil && objectPaths[r.URL.Path] == "" {
		h.api.ServeHTTP(w, r)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	op, ticket, key, body, err := h.api.objectRequest(r)
	if err != nil {
		mediaHTTPError(w, err)
		return
	}
	ctx := r.Context()
	current := func() bool {
		return ctx.Err() == nil && h.host.Current(ctx, ticket) && ctx.Err() == nil
	}
	if !current() {
		mediaHTTPError(w, c.Denied)
		return
	}
	out, err := h.api.DispatchObject(ctx, ticket, op, key, body, h.host)
	if !current() {
		mediaHTTPError(w, c.Denied)
		return
	}
	if err != nil {
		mediaHTTPError(w, err)
		return
	}
	encoded, err := json.Marshal(out)
	if !current() {
		mediaHTTPError(w, c.Denied)
		return
	}
	if err != nil || out == nil || len(encoded) > 1<<20 {
		mediaHTTPError(w, c.Unavailable)
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(encoded)
}
