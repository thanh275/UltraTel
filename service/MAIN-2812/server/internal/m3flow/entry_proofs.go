package m3flow

import (
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"strconv"
	"strings"
	"unicode/utf8"

	c "ultratel.local/chat/internal/chatcore"
)

// The private snapshot contains only immutable scalar values. Its source
// copy has no snapshot pointer. No caller-supplied projection, modified header
// or replacement request body can be paired with an earlier parse.
type parsedCommand struct {
	source EntryEvidence
	fields map[string]any
}

func (e EntryEvidence) commandFields() (map[string]any, error) {
	command := e.command
	e.command = nil
	if command == nil || command.source != e || command.fields == nil {
		return nil, c.Denied
	}
	return maps.Clone(command.fields), nil
}

type EntryEvidence struct {
	command                                                                  *parsedCommand
	Operation, Method, AbsoluteURI, Key, Device, Bearer, Flow, Receipt, Body string
}

func readEntry(r *http.Request, origin, webOrigin, op, path string) (EntryEvidence, error) {
	var zero EntryEvidence
	if r == nil || r.URL == nil || r.TLS == nil {
		return zero, c.Invalid
	}
	ctx := r.Context()
	if ctx.Err() != nil {
		return zero, c.Unavailable
	}
	u := r.URL
	method := http.MethodPost
	if op == "changeIdentity" {
		if path != "/v1/profile" {
			return zero, c.Invalid
		}
		method = http.MethodPatch
	} else if path == "/v1/profile" {
		return zero, c.Invalid
	}
	if !validSessionOrigin(origin) || origin != "https://"+r.Host || r.Method != method ||
		(webOrigin != "" && (!validSessionOrigin(webOrigin) || webOrigin == origin)) ||
		u.Path != path || !strings.HasPrefix(path, "/v1/") || strings.Contains(path, "//") || strings.ContainsAny(path, "%\\?#") ||
		u.IsAbs() || u.Host != "" || u.Opaque != "" || u.User != nil || u.RawPath != "" ||
		u.Fragment != "" || u.RawFragment != "" || u.RawQuery != "" || u.ForceQuery ||
		u.RequestURI() != path || (r.RequestURI != "" && r.RequestURI != path) ||
		r.Body == nil || r.ContentLength < 1 || r.ContentLength > 65536 ||
		len(r.TransferEncoding) != 0 || len(r.Trailer) != 0 {
		return zero, c.Invalid
	}
	for _, segment := range strings.Split(path, "/") {
		if segment == "." || segment == ".." {
			return zero, c.Invalid
		}
	}
	headers := make(map[string]string, len(r.Header))
	for name, values := range r.Header {
		name = strings.ToLower(name)
		if _, exists := headers[name]; exists || len(values) != 1 {
			return zero, c.Invalid
		}
		value := values[0]
		if strings.ContainsAny(value, "\r\n\x00") {
			return zero, c.Invalid
		}
		switch name {
		case "authorization", "x-device-proof", "x-flow-proof", "x-operation-proof", "idempotency-key", "content-type",
			"accept", "accept-encoding", "accept-language", "user-agent", "cache-control", "pragma",
			"sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform", "priority", "dnt", "sec-gpc", "accept-charset", "sec-fetch-user":
		case "sec-fetch-site", "sec-fetch-mode":
			// Validate against Origin after collecting all headers.
		case "sec-fetch-dest":
			if value != "empty" {
				return zero, c.Invalid
			}
		case "referer":
			if origin == "" || (value != origin && (len(value) <= len(origin) || value[:len(origin)+1] != origin+"/")) {
				return zero, c.Invalid
			}
			for _, ch := range value {
				if ch == '\\' || ch < 0x20 || (ch >= 0x7f && ch <= 0x9f) {
					return zero, c.Invalid
				}
			}
		case "content-length":
			if value != strconv.FormatInt(r.ContentLength, 10) {
				return zero, c.Invalid
			}
		case "origin":
			if value != origin && (webOrigin == "" || value != webOrigin) {
				return zero, c.Invalid
			}
		case "connection":
			if !strings.EqualFold(value, "close") && !strings.EqualFold(value, "keep-alive") {
				return zero, c.Invalid
			}
		default:
			return zero, c.Invalid
		}
		headers[name] = value
	}
	web := webOrigin != "" && headers["origin"] == webOrigin
	if _, present := headers["referer"]; web && present {
		return zero, c.Invalid
	}
	if site, present := headers["sec-fetch-site"]; present {
		if (web && site != "same-site" && site != "cross-site") || (!web && site != "same-origin") {
			return zero, c.Invalid
		}
	}
	if mode, present := headers["sec-fetch-mode"]; present && mode != "cors" && (web || mode != "same-origin") {
		return zero, c.Invalid
	}
	device, key := headers["x-device-proof"], headers["idempotency-key"]
	if headers["content-type"] != "application/json" || !privateHeaderValid(device, 8192) || !privateHeaderValid(key, 256) {
		return zero, c.Invalid
	}
	auth, hasSession := headers["authorization"]
	flow, hasFlow := headers["x-flow-proof"]
	receipt, hasReceipt := headers["x-operation-proof"]
	var needSession, needFlow, needReceipt bool
	switch op {
	case "startAuth", "createQR", "claimQR":
	case "sendOTP", "checkOTP", "register", "cancelAuth":
		needFlow = true
	case "approveQR", "beginEdit", "refreshLocked":
		needSession = true
	case "changeIdentity":
		needSession, needFlow = true, true
	case "restart", "restartAccount":
		needReceipt = true
	case "unlock":
		needSession, needFlow = hasSession, !hasSession
	default:
		return zero, c.Invalid
	}
	if hasSession != needSession || hasFlow != needFlow || hasReceipt != needReceipt ||
		(hasFlow && !privateHeaderValid(flow, 8192)) || (hasReceipt && !privateHeaderValid(receipt, 8192)) {
		return zero, c.Invalid
	}
	var bearer string
	if hasSession {
		if !strings.HasPrefix(auth, "Bearer ") || !privateHeaderValid(auth[len("Bearer "):], 8192) {
			return zero, c.Invalid
		}
		bearer = auth[len("Bearer "):]
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, r.ContentLength+1))
	defer clear(body)
	if ctx.Err() != nil {
		return zero, c.Unavailable
	}
	if err != nil || int64(len(body)) != r.ContentLength || len(r.Trailer) != 0 ||
		!utf8.Valid(body) || !json.Valid(body) || !objectSurrogatesValid(body) {
		return zero, c.Invalid
	}
	fields, err := parseEntry(op, key, body)
	if err != nil || ctx.Err() != nil {
		return zero, c.Invalid
	}
	evidence := EntryEvidence{
		Operation: op, Method: r.Method, AbsoluteURI: origin + path, Key: key,
		Device: device, Bearer: bearer, Flow: flow, Receipt: receipt, Body: string(body),
	}
	evidence.command = &parsedCommand{source: evidence, fields: fields}
	return evidence, nil
}
