package m4flow

import (
	"errors"
	"io"
	"mime"
	"net/netip"
	"net/http"
	"strconv"
	"strings"
)

func validCallHost(host string) bool {
	if host == "" {
		return false
	}
	name, port, hasPort := strings.Cut(host, ":")
	if host[0] == '[' {
		end := strings.IndexByte(host, ']')
		if end < 0 {
			return false
		}
		addr, err := netip.ParseAddr(host[1:end])
		if err != nil || !addr.Is6() || addr.Zone() != "" {
			return false
		}
		rest := host[end+1:]
		port, hasPort = strings.CutPrefix(rest, ":")
		if rest != "" && !hasPort {
			return false
		}
	} else {
		name = strings.TrimSuffix(name, ".")
		if len(name) == 0 || len(name) > 253 {
			return false
		}
		for _, label := range strings.Split(name, ".") {
			if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
				return false
			}
			for _, ch := range label {
				if !(ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' || ch == '-') {
					return false
				}
			}
		}
	}
	if hasPort {
		n, err := strconv.ParseUint(port, 10, 16)
		return err == nil && n != 0
	}
	return true
}

func cleanCallHeader(value string) bool {
	if value == "" {
		return false
	}
	for _, ch := range value {
		if ch < '!' || ch > '~' || ch == ',' {
			return false
		}
	}
	return true
}

// callRequest validates only the envelope. The host must subsequently authenticate
// the proofs against the exact TLS request, original body bytes and device.
func callRequest(r *http.Request) (op, key string, body []byte, err error) {
	bad := errors.New("invalid call request")
	const maxBody = 1 << 20
	if r == nil || r.URL == nil || r.Method != http.MethodPost || r.TLS == nil ||
		!validCallHost(r.Host) || r.Context().Err() != nil || r.Body == nil ||
		r.ContentLength > maxBody || len(r.Trailer) != 0 || len(r.TransferEncoding) != 0 {
		return "", "", nil, bad
	}
	u := r.URL
	schema, ok := callSchemas[u.Path]
	if !ok || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawFragment != "" ||
		u.RawPath != "" || u.Opaque != "" || u.User != nil || u.OmitHost ||
		(u.Scheme != "" && u.Scheme != "https") || (u.Host != "" && u.Host != r.Host) ||
		(r.RequestURI != "" && r.RequestURI != u.Path &&
			!(u.Scheme == "https" && u.Host == r.Host && r.RequestURI == "https://"+r.Host+u.Path)) {
		return "", "", nil, bad
	}
	op = schema.kind
	proof := "authorization"
	switch op {
	case "issueCallGrant", "revokeCallGrant", "reportMedia", "endCall", "leaveCallRoom", "signalCall":
		proof = "x-call-leg"
	case "declineCall":
		proof = "x-ring-proof"
	}
	needsKey := op != "getCall" && op != "callHistory"
	seen := make(map[string]bool)
	for name, values := range r.Header {
		name = strings.ToLower(name)
		switch name {
		case "trailer", "transfer-encoding", "content-encoding", "x-http-method-override", "x-method-override", "x-http-method", "host":
			return "", "", nil, bad
		case "content-type", "x-device-proof", "x-call-leg", "x-ring-proof", "authorization", "idempotency-key":
		default:
			continue
		}
		if seen[name] || len(values) != 1 {
			return "", "", nil, bad
		}
		seen[name] = true
		value := values[0]
		switch name {
		case "content-type":
			media, params, parseErr := mime.ParseMediaType(value)
			if parseErr != nil || media != "application/json" ||
				(len(params) != 0 && (len(params) != 1 || !strings.EqualFold(params["charset"], "utf-8"))) {
				return "", "", nil, bad
			}
			continue
		case "idempotency-key":
			if !needsKey {
				return "", "", nil, bad
			}
			key = value
		case "x-device-proof":
		default:
			if name != proof {
				return "", "", nil, bad
			}
			if name == "authorization" {
				scheme, token, found := strings.Cut(value, " ")
				if !found || !strings.EqualFold(scheme, "Bearer") {
					return "", "", nil, bad
				}
				value = token
			}
		}
		if !cleanCallHeader(value) {
			return "", "", nil, bad
		}
	}
	if !seen["content-type"] || !seen["x-device-proof"] || !seen[proof] || seen["idempotency-key"] != needsKey {
		return "", "", nil, bad
	}
	body, err = io.ReadAll(io.LimitReader(r.Body, maxBody+1))
	if err != nil || len(body) > maxBody || r.Context().Err() != nil || len(r.Trailer) != 0 ||
		(r.ContentLength >= 0 && int64(len(body)) != r.ContentLength) {
		return "", "", nil, bad
	}
	return op, key, body, nil
}
