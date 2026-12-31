package m3flow

import (
	"bytes"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
)

func privateHeaderValid(value string, limit int) bool {
	if len(value) == 0 || len(value) > limit {
		return false
	}
	for i := 0; i < len(value); i++ {
		if value[i] < 0x21 || value[i] > 0x7e || value[i] == ',' {
			return false
		}
	}
	return true
}

func (api M2API) verifyPrivate(r *http.Request, method, path string, write bool) (devices.Ticket, string, []byte, error) {
	return api.verifyPrivateTarget(r, method, path, write, "")
}

func (api M2API) verifyPage(r *http.Request, path string, allowed ...string) (devices.Ticket, url.Values, error) {
	var zero devices.Ticket
	if r == nil || r.URL == nil {
		return zero, nil, c.Invalid
	}
	rawQuery := r.URL.RawQuery
	if len(rawQuery) > 4096 || strings.Contains(rawQuery, "#") {
		return zero, nil, c.Invalid
	}
	values, err := url.ParseQuery(rawQuery)
	if err != nil || rawQuery != values.Encode() {
		return zero, nil, c.Invalid
	}
	permitted := make(map[string]bool, len(allowed))
	for _, name := range allowed {
		permitted[name] = true
	}
	for name, entries := range values {
		if name == "" || !permitted[name] || len(entries) != 1 || entries[0] == "" ||
			!utf8.ValidString(name) || !utf8.ValidString(entries[0]) ||
			strings.IndexFunc(name, unicode.IsControl) >= 0 || strings.IndexFunc(entries[0], unicode.IsControl) >= 0 {
			return zero, nil, c.Invalid
		}
	}
	ticket, _, _, err := api.verifyPrivateTarget(r, http.MethodGet, path, false, rawQuery)
	if err != nil {
		return zero, nil, err
	}
	return ticket, values, nil
}

func (api M2API) verifyPrivateTarget(r *http.Request, method, path string, write bool, rawQuery string) (devices.Ticket, string, []byte, error) {
	var zero devices.Ticket
	if api.Authority == nil || api.DB == nil {
		return zero, "", nil, c.Unavailable
	}
	if r == nil || r.URL == nil || r.TLS == nil {
		return zero, "", nil, c.Invalid
	}
	ctx := r.Context()
	if ctx.Err() != nil {
		return zero, "", nil, c.Unavailable
	}
	u := r.URL
	target := path
	if rawQuery != "" {
		target += "?" + rawQuery
	}
	origin := "https://" + r.Host
	if !validSessionOrigin(origin) || r.Method != method || u.Path != path ||
		!strings.HasPrefix(path, "/v1/") || strings.Contains(path, "//") || strings.ContainsAny(path, "%\\?#") ||
		u.IsAbs() || u.Host != "" || u.Opaque != "" || u.User != nil || u.RawPath != "" ||
		u.Fragment != "" || u.RawFragment != "" || u.RawQuery != rawQuery || u.ForceQuery ||
		u.RequestURI() != target || (r.RequestURI != "" && r.RequestURI != target) ||
		len(r.TransferEncoding) != 0 || len(r.Trailer) != 0 {
		return zero, "", nil, c.Invalid
	}
	for _, segment := range strings.Split(path, "/") {
		if segment == "." || segment == ".." {
			return zero, "", nil, c.Invalid
		}
	}
	headers := make(map[string]string)
	for name, values := range r.Header {
		name = strings.ToLower(name)
		switch name {
		case "cookie", "content-encoding", "transfer-encoding", "x-call-leg", "x-ring-proof", "trailer", "upgrade",
			"x-http-method-override", "x-http-method", "x-method-override", "http-method-override", "method-override":
			return zero, "", nil, c.Invalid
		case "connection":
			for _, value := range values {
				for _, token := range strings.Split(value, ",") {
					if strings.EqualFold(strings.TrimSpace(token), "upgrade") {
						return zero, "", nil, c.Invalid
					}
				}
			}
		case "authorization", "x-device-proof", "idempotency-key", "content-type", "content-length":
			if _, exists := headers[name]; exists || len(values) != 1 {
				return zero, "", nil, c.Invalid
			}
			headers[name] = values[0]
		}
	}
	if length, ok := headers["content-length"]; ok && (r.ContentLength < 0 || length != strconv.FormatInt(r.ContentLength, 10)) {
		return zero, "", nil, c.Invalid
	}
	auth, proof := headers["authorization"], headers["x-device-proof"]
	if !strings.HasPrefix(auth, "Bearer ") || !privateHeaderValid(auth[len("Bearer "):], 8192) || !privateHeaderValid(proof, 8192) {
		return zero, "", nil, c.Denied
	}
	key, hasKey := headers["idempotency-key"]
	if hasKey != write || (write && !privateHeaderValid(key, 512)) {
		return zero, "", nil, c.Invalid
	}
	contentType, hasType := headers["content-type"]
	var body []byte
	switch method {
	case http.MethodGet:
		if write || r.ContentLength != 0 || hasType {
			return zero, "", nil, c.Invalid
		}
		if r.Body != nil {
			data, err := io.ReadAll(io.LimitReader(r.Body, 1))
			if err != nil || len(data) != 0 {
				return zero, "", nil, c.Invalid
			}
		}
	case http.MethodPost, http.MethodPut, http.MethodPatch:
		const limit = 1 << 20
		if contentType != "application/json" || r.Body == nil || r.ContentLength > limit {
			return zero, "", nil, c.Invalid
		}
		var err error
		body, err = io.ReadAll(io.LimitReader(r.Body, limit+1))
		if err != nil || len(body) == 0 || len(body) > limit ||
			(r.ContentLength >= 0 && int64(len(body)) != r.ContentLength) || !objectSurrogatesValid(body) {
			return zero, "", nil, c.Invalid
		}
	default:
		return zero, "", nil, c.Invalid
	}
	if len(r.Trailer) != 0 {
		return zero, "", nil, c.Invalid
	}
	if ctx.Err() != nil {
		return zero, "", nil, c.Unavailable
	}
	ticket, err := api.Authority.VerifyM2(ctx, auth[len("Bearer "):], proof, method, origin+target, key, bytes.Clone(body))
	if ctx.Err() != nil || err == c.Unavailable {
		return zero, "", nil, c.Unavailable
	}
	if err != nil || !ticket.Scope.Valid() || ticket.Session == "" || ticket.Epoch == 0 {
		return zero, "", nil, c.Denied
	}
	return ticket, key, body, nil
}
