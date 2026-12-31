package host

import (
	"crypto/tls"
	"encoding/base64"
	"net/http"
	"strings"
	"unicode"
)

func acceptEventRequest(r *http.Request, o Origins) bool {
	if r == nil || r.URL == nil || r.TLS == nil || r.TLS.Version < tls.VersionTLS13 {
		return false
	}
	host := strings.TrimPrefix(o.API, "https://")
	if r.TLS.ServerName != host || r.Host != host || r.Method != http.MethodGet ||
		r.Proto != "HTTP/1.1" || r.ProtoMajor != 1 || r.ProtoMinor != 1 {
		return false
	}
	const path = "/v1/events"
	u := r.URL
	if r.RequestURI != path || u.Path != path || u.RequestURI() != path ||
		u.User != nil || u.Scheme != "" || u.Host != "" || u.Opaque != "" ||
		u.RawPath != "" || u.ForceQuery || u.RawQuery != "" || u.Fragment != "" || u.RawFragment != "" {
		return false
	}
	if r.ContentLength != 0 || len(r.TransferEncoding) != 0 || len(r.Trailer) != 0 || r.Close {
		return false
	}

	fetch := false
	for k, values := range r.Header {
		if http.CanonicalHeaderKey(k) != k || len(values) != 1 {
			return false
		}
		v := values[0]
		if strings.IndexFunc(v, unicode.IsControl) >= 0 {
			return false
		}
		switch k {
		case "Connection", "Upgrade", "Sec-Websocket-Version", "Sec-Websocket-Protocol", "Sec-Websocket-Key":
			// Required fields are checked together below.
		case "Origin":
			if v == "" || v != o.Web {
				return false
			}
		case "Content-Length":
			if v != "0" {
				return false
			}
		case "Sec-Fetch-Mode":
			if v != "websocket" {
				return false
			}
			fetch = true
		case "Sec-Fetch-Site":
			if v != "same-site" && v != "cross-site" {
				return false
			}
			fetch = true
		case "Sec-Fetch-Dest":
			if v != "empty" {
				return false
			}
			fetch = true
		case "Sec-Websocket-Extensions":
			if strings.TrimSpace(v) == "" {
				return false
			}
			// Ignore the offer without negotiating any extensions.
		case "User-Agent", "Accept", "Accept-Encoding", "Accept-Language", "Accept-Charset",
			"Cache-Control", "Pragma", "Priority", "Dnt", "Sec-Gpc",
			"Sec-Ch-Ua", "Sec-Ch-Ua-Mobile", "Sec-Ch-Ua-Platform", "Sec-Ch-Ua-Platform-Version",
			"Sec-Ch-Ua-Arch", "Sec-Ch-Ua-Bitness", "Sec-Ch-Ua-Model", "Sec-Ch-Ua-Wow64",
			"Sec-Ch-Ua-Full-Version", "Sec-Ch-Ua-Full-Version-List", "Sec-Ch-Ua-Form-Factors":
		default:
			return false
		}
	}
	if fetch && r.Header.Get("Origin") != o.Web {
		return false
	}
	asciiEqualFold := func(value, token string) bool {
		for i := 0; i < len(value); i++ {
			if value[i] >= 0x80 {
				return false
			}
		}
		return strings.EqualFold(value, token)
	}
	if !asciiEqualFold(r.Header.Get("Connection"), "Upgrade") ||
		!asciiEqualFold(r.Header.Get("Upgrade"), "websocket") ||
		r.Header.Get("Sec-Websocket-Version") != "13" ||
		r.Header.Get("Sec-Websocket-Protocol") != "ultratel.v1" {
		return false
	}
	key := r.Header.Get("Sec-Websocket-Key")
	if len(key) != base64.StdEncoding.EncodedLen(16) {
		return false
	}
	decoded, err := base64.StdEncoding.Strict().DecodeString(key)
	return err == nil && len(decoded) == 16 && base64.StdEncoding.EncodeToString(decoded) == key
}
