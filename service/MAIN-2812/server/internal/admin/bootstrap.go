package admin

import (
	"io"
	"net/http"
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"
)

func bootstrapValue(v string) bool {
	return utf8.ValidString(v) && clean(v) && utf8.RuneCountInString(v) <= 256 &&
		strings.IndexFunc(v, func(r rune) bool { return !unicode.IsGraphic(r) }) < 0
}

func bootstrapRequest(r *http.Request) bool {
	if r.TLS == nil || r.Context().Err() != nil || r.Method != http.MethodGet ||
		!unambiguousURL(r) || r.URL.Path != "/v1/bootstrap" || len(r.URL.RawQuery) > 8192 ||
		r.ContentLength != 0 || len(r.TransferEncoding) != 0 || len(r.Trailer) != 0 {
		return false
	}
	u := r.URL
	if u.Scheme != "" || u.Host != "" {
		if u.Scheme != "https" || u.Host == "" || u.Host != r.Host || r.RequestURI != u.String() {
			return false
		}
	} else if r.RequestURI != u.RequestURI() {
		return false
	}
	seen := make(map[string]bool, len(r.Header))
	for name, values := range r.Header {
		name = strings.ToLower(name)
		if seen[name] || len(values) != 1 {
			return false
		}
		seen[name] = true
		switch name {
		case "accept", "accept-encoding", "accept-language", "user-agent", "cache-control", "pragma",
			"sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform", "priority", "dnt", "sec-gpc", "accept-charset", "sec-fetch-user":
		case "sec-fetch-site":
			if values[0] != "same-origin" {
				return false
			}
		case "sec-fetch-mode":
			if !one(values[0], "cors", "same-origin") {
				return false
			}
		case "sec-fetch-dest":
			if values[0] != "empty" {
				return false
			}
		case "origin":
			if values[0] != "https://"+r.Host {
				return false
			}
		case "connection":
			if !one(strings.ToLower(values[0]), "close", "keep-alive") {
				return false
			}
		case "content-length":
			if values[0] != "0" {
				return false
			}
		default:
			return false
		}
	}
	if r.Body != nil && r.Body != http.NoBody {
		var b [1]byte
		if n, err := r.Body.Read(b[:]); n != 0 || err != io.EOF {
			return false
		}
	}
	return true
}

// Bootstrap exposes only the startup decisions from the public policy.
func (s Service) Bootstrap() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		headers(w)
		if s.DB == nil || s.Trust == nil || !token.MatchString(s.Environment) ||
			s.Auth != nil || s.Fences != nil || s.Owner != "" || s.MacSHA256 != "" {
			respond(w, nil, missing)
			return
		}
		if !bootstrapRequest(r) {
			respond(w, nil, invalid)
			return
		}
		q, e := url.ParseQuery(r.URL.RawQuery)
		p := q.Get("platform")
		if e != nil || len(q) != 3 || len(q["build"]) != 1 || len(q["locale"]) != 1 ||
			len(q["platform"]) != 1 || !platform(p) || !bootstrapValue(q.Get("build")) ||
			!bootstrapValue(q.Get("locale")) || r.URL.RawQuery != q.Encode() || r.Context().Err() != nil {
			respond(w, nil, invalid)
			return
		}
		c, e := s.load(r.Context(), s.DB, false)
		if e != nil {
			respond(w, nil, missing)
			return
		}
		v, e := s.public(r.Context(), c, p)
		if e != nil || r.Context().Err() != nil {
			respond(w, nil, missing)
			return
		}
		all := v.Maintenance == "all"
		respond(w, map[string]any{
			"min_version":       v.Minimum,
			"policy":            v.Registration,
			"maintenance":       all,
			"stop_login":        all || v.Maintenance == "login",
			"stop_registration": all || v.Maintenance == "registration" || v.Registration == "closed",
		}, nil)
	})
}
