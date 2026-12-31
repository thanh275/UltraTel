package m3flow

import (
	"bytes"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"

	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
)

func validObjectHost(host string) bool {
	if host == "" {
		return false
	}
	name := host
	if strings.Contains(host, ":") {
		if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
			name = host[1 : len(host)-1]
		} else {
			h, port, err := net.SplitHostPort(host)
			p, e := strconv.ParseUint(port, 10, 16)
			if err != nil || e != nil || p == 0 {
				return false
			}
			name = h
		}
	}
	if strings.HasPrefix(host, "[") {
		return strings.Contains(name, ":") && net.ParseIP(name) != nil
	}
	if len(name) > 253 {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, ch := range label {
			if !(ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' || ch == '-') {
				return false
			}
		}
	}
	return true
}

func (api M2API) objectRequest(r *http.Request) (op string, t devices.Ticket, key string, body []byte, err error) {
	if r == nil || r.URL == nil || r.Body == nil || api.Authority == nil || r.TLS == nil || !validObjectHost(r.Host) {
		return "", devices.Ticket{}, "", nil, c.Denied
	}
	ctx := r.Context()
	if ctx.Err() != nil {
		return "", devices.Ticket{}, "", nil, c.Unavailable
	}
	u := r.URL
	op = objectPaths[u.Path]
	if op == "" || r.Method != http.MethodPost || r.RequestURI != u.Path || u.IsAbs() || u.Host != "" || u.User != nil ||
		u.Opaque != "" || u.RawPath != "" || u.ForceQuery || u.RawQuery != "" || u.Fragment != "" || u.RawFragment != "" ||
		len(r.TransferEncoding) != 0 || len(r.Trailer) != 0 || r.ContentLength > 1<<20 {
		return "", devices.Ticket{}, "", nil, c.Invalid
	}
	headers := make(map[string]string, 4)
	for name, values := range r.Header {
		n := strings.ToLower(name)
		switch n {
		case "cookie", "cookie2", "host", "content-encoding", "transfer-encoding", "trailer", "x-http-method-override", "x-method-override", "x-http-method", "x-original-url", "x-rewrite-url", "forwarded", "x-forwarded-host", "x-forwarded-proto":
			return "", devices.Ticket{}, "", nil, c.Denied
		case "content-type", "authorization", "x-device-proof", "idempotency-key":
			if _, seen := headers[n]; seen || len(values) != 1 || values[0] == "" {
				return "", devices.Ticket{}, "", nil, c.Invalid
			}
			headers[n] = values[0]
		}
	}
	clean := func(value string) bool {
		return value != "" && strings.IndexFunc(value, func(ch rune) bool {
			return ch <= ' ' || ch >= 0x7f || ch == ','
		}) < 0
	}
	auth, proof := headers["authorization"], headers["x-device-proof"]
	if !strings.HasPrefix(auth, "Bearer ") || !clean(auth[7:]) || !clean(proof) {
		return "", devices.Ticket{}, "", nil, c.Denied
	}
	key = headers["idempotency-key"]
	if headers["content-type"] != "application/json" || op == "listMedia" && key != "" ||
		op != "listMedia" && (!clean(key) || len(key) > 512) {
		return "", devices.Ticket{}, "", nil, c.Invalid
	}
	body, err = io.ReadAll(io.LimitReader(r.Body, (1<<20)+1))
	if ctx.Err() != nil {
		return "", devices.Ticket{}, "", nil, c.Unavailable
	}
	if err != nil || len(body) == 0 || len(body) > 1<<20 || len(r.Trailer) != 0 {
		return "", devices.Ticket{}, "", nil, c.Invalid
	}
	t, err = api.Authority.VerifyM2(ctx, auth[7:], proof, r.Method, "https://"+r.Host+u.RequestURI(), key, bytes.Clone(body))
	if ctx.Err() != nil {
		return "", devices.Ticket{}, "", nil, c.Unavailable
	}
	if err != nil || !t.Scope.Valid() || t.Epoch == 0 || strings.TrimSpace(t.Session) == "" {
		return "", devices.Ticket{}, "", nil, c.Denied
	}
	return op, t, key, body, nil
}
