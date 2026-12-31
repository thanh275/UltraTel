package host

import (
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"strings"
	"time"
)

type providerTransport struct {
	authority string
	transport *http.Transport
}

func providerClient(authority string, timeout time.Duration) (*http.Client, error) {
	if timeout <= 0 || timeout > 2*time.Minute {
		return nil, errors.New("invalid provider timeout")
	}
	switch authority {
	case "email.ap-southeast-1.amazonaws.com", "fcm.googleapis.com", "identitytoolkit.googleapis.com":
	default:
		const suffix = ".r2.cloudflarestorage.com"
		if len(authority) != 32+len(suffix) || !strings.HasSuffix(authority, suffix) {
			return nil, errors.New("invalid provider authority")
		}
		for _, c := range authority[:32] {
			if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
				return nil, errors.New("invalid provider authority")
			}
		}
	}

	dialer := &net.Dialer{Timeout: timeout, KeepAlive: -1}
	transport := &http.Transport{
		Proxy:                 nil,
		DialContext:           dialer.DialContext,
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
		DisableKeepAlives:     true,
		ForceAttemptHTTP2:     false,
		TLSNextProto:          make(map[string]func(string, *tls.Conn) http.RoundTripper),
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			ServerName: authority,
			NextProtos: []string{"http/1.1"},
		},
	}
	return &http.Client{
		Transport: &providerTransport{authority: authority, transport: transport},
		Timeout:   timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("provider redirect denied")
		},
	}, nil
}

func (t *providerTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	reject := func() (*http.Response, error) {
		if req != nil && req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, errors.New("provider request denied")
	}
	if req == nil || req.URL == nil || req.Context() == nil || req.Context().Err() != nil {
		return reject()
	}
	u := req.URL
	if u.Scheme != "https" || u.Host != t.authority || u.User != nil ||
		u.Opaque != "" || u.Fragment != "" || u.RawFragment != "" ||
		req.RequestURI != "" || (req.Host != "" && req.Host != t.authority) {
		return reject()
	}
	for name := range req.Header {
		if strings.EqualFold(name, "Host") {
			return reject()
		}
	}
	resp, err := t.transport.RoundTrip(req)
	if err != nil {
		return nil, errors.New("provider request failed")
	}
	return resp, nil
}
