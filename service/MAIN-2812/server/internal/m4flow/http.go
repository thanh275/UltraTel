package m4flow

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"strings"

	c "ultratel.local/chat/internal/chatcore"
)

// CallHost authenticates live device authorization against the request context,
// exact TLS host origin, method, operation, key, original body and applicable
// session, leg or ring proof. The returned access must remain request-scoped.
type CallHost interface {
	Authenticate(r *http.Request, op string, body []byte) (CallAccess, error)
}

type CallHTTP struct {
	ledger *Ledger
	host   CallHost
}

var _ http.Handler = (*CallHTTP)(nil)

func nilCallHTTPValue(v any) bool {
	if v == nil {
		return true
	}
	x := reflect.ValueOf(v)
	switch x.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return x.IsNil()
	}
	return false
}

func NewCallHTTP(l *Ledger, host CallHost) (*CallHTTP, error) {
	if l == nil || nilCallHTTPValue(host) {
		return nil, c.Unavailable
	}
	p, ok := l.source.(*protectedAuthority)
	if !ok || p == nil || p.transport == nil {
		return nil, c.Unavailable
	}
	s, ok := p.Authority.(*sqlCalls)
	if !ok || s == nil {
		return nil, c.Unavailable
	}
	return &CallHTTP{ledger: l, host: host}, nil
}

func writeCallError(w http.ResponseWriter, err error) {
	status, code := http.StatusServiceUnavailable, "UNAVAILABLE"
	switch {
	case errors.Is(err, c.Denied):
		status, code = http.StatusForbidden, "DENIED"
	case errors.Is(err, c.Invalid):
		status, code = http.StatusUnprocessableEntity, "INVALID"
	case errors.Is(err, c.Stale):
		status, code = http.StatusConflict, "STALE"
	}
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"code": code})
}

func (h *CallHTTP) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	op, key, body, err := callRequest(r)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if err != nil {
		writeCallError(w, c.Invalid)
		return
	}
	for name := range r.Header {
		if strings.EqualFold(name, "Cookie") {
			writeCallError(w, c.Denied)
			return
		}
	}
	if h == nil || h.ledger == nil || nilCallHTTPValue(h.host) {
		writeCallError(w, c.Unavailable)
		return
	}
	ctx, path := r.Context(), r.URL.Path
	if ctx.Err() != nil {
		writeCallError(w, c.Denied)
		return
	}
	access, err := h.host.Authenticate(r, op, bytes.Clone(body))
	if err != nil {
		writeCallError(w, err)
		return
	}
	if ctx.Err() != nil || nilCallHTTPValue(access) || !access.Current() {
		writeCallError(w, c.Denied)
		return
	}
	ticket := access.Ticket()
	current := func() bool {
		return ctx.Err() == nil && access.Current() && access.Ticket() == ticket && ctx.Err() == nil
	}
	if !current() {
		writeCallError(w, c.Denied)
		return
	}
	out, err := DispatchCall(h.ledger, access, path, key, body)
	if !current() {
		writeCallError(w, c.Denied)
		return
	}
	if err != nil {
		writeCallError(w, err)
		return
	}
	data, err := json.Marshal(out)
	if err != nil {
		writeCallError(w, c.Unavailable)
		return
	}
	if !current() {
		writeCallError(w, c.Denied)
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}
