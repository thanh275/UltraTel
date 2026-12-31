package host

import (
	"errors"
	"regexp"
	"strconv"
	"strings"
)

// Origins is immutable configuration supplied by the trusted supervisor.
// The serving layer must enforce a separate private owner tunnel and TLS
// certificate verification. TURN requires independent network clearance.
type Origins struct {
	Environment, API, Socket, Web, Owner, RTC, TURN string
}

var (
	errInvalidOrigins = errors.New("invalid origins")
	originEnvironment = regexp.MustCompile(`^[a-z]([a-z0-9-]{0,61}[a-z0-9])?$`)
	originLabel       = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	originTLD         = regexp.MustCompile(`^[a-z]{2,63}$`)
	originNumber      = regexp.MustCompile(`^([0-9]+|0x[0-9a-f]+)$`)
	originTURN        = regexp.MustCompile(`^turns:([^:]+):([1-9][0-9]{0,4})\?transport=tcp$`)
)

func validOriginHost(host string) bool {
	if len(host) > 253 {
		return false
	}
	labels := strings.Split(host, ".")
	if len(labels) < 2 || !originTLD.MatchString(labels[len(labels)-1]) {
		return false
	}
	for _, label := range labels {
		if !originLabel.MatchString(label) || strings.HasPrefix(label, "xn--") || originNumber.MatchString(label) {
			return false
		}
	}
	return true
}

func (o Origins) Validate(environment string) error {
	if o.Environment != environment || !originEnvironment.MatchString(environment) {
		return errInvalidOrigins
	}
	turn := originTURN.FindStringSubmatch(o.TURN)
	if turn == nil {
		return errInvalidOrigins
	}
	port, err := strconv.Atoi(turn[2])
	if err != nil || port < 1 || port > 65535 {
		return errInvalidOrigins
	}
	api, apiOK := strings.CutPrefix(o.API, "https://")
	web, webOK := strings.CutPrefix(o.Web, "https://")
	owner, ownerOK := strings.CutPrefix(o.Owner, "https://")
	rtc, rtcOK := strings.CutPrefix(o.RTC, "wss://")
	if !apiOK || !webOK || !ownerOK || !rtcOK || o.Socket != "wss://"+api {
		return errInvalidOrigins
	}
	seen := make(map[string]bool, 5)
	for _, host := range []string{api, web, owner, rtc, turn[1]} {
		if !validOriginHost(host) || seen[host] {
			return errInvalidOrigins
		}
		seen[host] = true
	}
	return nil
}
