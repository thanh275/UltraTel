package m5runtime

import (
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

func chatWebValid(web, api, owner string) bool {
	seen := make(map[string]bool)
	for _, s := range []string{web, api, owner} {
		u, err := origin(s)
		if err != nil || u.Host != u.Hostname() || len(u.Host) > 253 || seen[u.Host] {
			return false
		}
		if _, err := netip.ParseAddr(u.Host); err == nil {
			return false
		}
		labels := strings.Split(u.Host, ".")
		if len(labels) < 2 || strings.Trim(labels[len(labels)-1], "0123456789") == "" {
			return false
		}
		for _, part := range labels {
			if len(part) == 0 || len(part) > 63 || part[0] == '-' || part[len(part)-1] == '-' {
				return false
			}
			for _, c := range part {
				if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
					return false
				}
			}
		}
		seen[u.Host] = true
	}
	return true
}

func chatWebMethod(method string) bool {
	switch method {
	case http.MethodGet, http.MethodPost, http.MethodPatch, http.MethodPut, http.MethodDelete:
		return true
	}
	return false
}

var chatWebMessagesPath = regexp.MustCompile(`^/v1/conversations/[A-Za-z0-9_-]{1,256}/messages$`)

func chatWebQuery(r *http.Request) bool {
	u := r.URL
	raw := u.RawQuery
	if raw == "" {
		return true
	}
	if len(raw) > 4096 || strings.Contains(raw, "#") || u.Scheme == "wss" || u.Scheme == "ws" ||
		len(r.Header.Values("Upgrade")) != 0 ||
		r.Method != http.MethodGet && !(r.Method == http.MethodOptions && r.Header.Get("Access-Control-Request-Method") == http.MethodGet) {
		return false
	}
	allowed := map[string]bool{"cursor": true}
	switch u.Path {
	case "/v1/conversations":
		allowed["limit"] = true
	case "/v1/sync/history":
		allowed["limit"] = true
		allowed["chat"] = true
	case "/v1/sync":
		allowed["limit"] = true
		allowed["generation"] = true
	case "/v1/alerts/official":
	default:
		if !chatWebMessagesPath.MatchString(u.Path) {
			return false
		}
		allowed["limit"] = true
	}
	values, err := url.ParseQuery(raw)
	if err != nil || values.Encode() != raw {
		return false
	}
	for name, entries := range values {
		if !allowed[name] || len(entries) != 1 || entries[0] == "" ||
			!utf8.ValidString(entries[0]) || strings.IndexFunc(entries[0], unicode.IsControl) >= 0 {
			return false
		}
	}
	return true
}

func chatWebPath(r *http.Request) bool {
	u := r.URL
	if u == nil || u.RawPath != "" || !chatWebQuery(r) || u.ForceQuery || u.Fragment != "" ||
		!strings.HasPrefix(u.Path, "/v1/") || strings.HasSuffix(u.Path, "/") ||
		strings.ContainsAny(u.Path, ".\\%") || strings.Contains(u.Path, "//") || u.EscapedPath() != u.Path {
		return false
	}
	for _, prefix := range []string{"/v1/events", "/v1/quota/policy", "/v1/internal", "/v1/admin"} {
		if u.Path == prefix || strings.HasPrefix(u.Path, prefix+"/") {
			return false
		}
	}
	return true
}

func chatWebHeaders(value string) ([]string, bool) {
	var headers []string
	seen := make(map[string]bool)
	for _, item := range strings.Split(value, ",") {
		name := http.CanonicalHeaderKey(strings.Trim(item, " \t"))
		switch name {
		case "Content-Type", "Idempotency-Key", "Cache-Control", "Pragma", "Authorization",
			"X-Device-Proof", "X-Flow-Proof", "X-Operation-Proof", "X-Call-Leg", "X-Ring-Proof":
		default:
			return nil, false
		}
		if seen[name] {
			return nil, false
		}
		seen[name] = true
		headers = append(headers, name)
	}
	return headers, true
}

func allowChatWeb(w http.ResponseWriter, r *http.Request, web, api string) bool {
	h := w.Header()
	h.Add("Vary", "Origin")
	h.Add("Vary", "Access-Control-Request-Method")
	h.Add("Vary", "Access-Control-Request-Headers")
	deny := func() bool {
		w.WriteHeader(http.StatusForbidden)
		return false
	}
	preflight := r.Method == http.MethodOptions
	fields := make(map[string]string)
	for key, values := range r.Header {
		name := http.CanonicalHeaderKey(key)
		switch name {
		case "Cookie", "Proxy-Authorization", "X-Admin-Intent", "Access-Control-Request-Private-Network":
			return deny()
		case "Origin", "Access-Control-Request-Method", "Access-Control-Request-Headers":
			if _, exists := fields[name]; exists || len(values) != 1 || values[0] == "" || name != "Origin" && !preflight {
				return deny()
			}
			fields[name] = values[0]
		default:
			if preflight && (name == "Authorization" || name == "X-Call-Leg" || strings.HasSuffix(name, "-Proof")) {
				return deny()
			}
		}
	}
	from, present := fields["Origin"]
	if !present || from == api {
		if preflight {
			return deny()
		}
		return true
	}
	if from != web || !chatWebPath(r) {
		return deny()
	}
	if preflight {
		method := fields["Access-Control-Request-Method"]
		if !chatWebMethod(method) || r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
			return deny()
		}
		if value, ok := fields["Access-Control-Request-Headers"]; ok {
			headers, valid := chatWebHeaders(value)
			if !valid {
				return deny()
			}
			h.Set("Access-Control-Allow-Headers", strings.Join(headers, ", "))
		}
		h.Set("Access-Control-Allow-Origin", web)
		h.Set("Access-Control-Allow-Methods", method)
		w.WriteHeader(http.StatusNoContent)
		return false
	}
	if !chatWebMethod(r.Method) {
		return deny()
	}
	h.Set("Access-Control-Allow-Origin", web)
	h.Set("Access-Control-Expose-Headers", "Retry-After, ETag")
	return true
}
