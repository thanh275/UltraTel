// Package metricwire defines the private D1 metric/v1 envelope. No listeners,
// credential lookup, database, control plane, identifiers or content fields.
package metricwire

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"regexp"
	"time"
)

const MaxPacket = 4096
const domain = "UltraTel/D1/metric/v1"
const largest int64 = 9007199254740991

var label = regexp.MustCompile(`^[A-Za-z0-9_-]{1,96}$`)
var rejected = errors.New("metric unavailable")

// Pin is provisioned per slot out of band, never taken from a packet.
type Pin struct {
	Name, Source, Environment string
	Key                       ed25519.PublicKey
	MaxAge                    time.Duration
}

// Field order, UTC spelling and the distinction between null and 0 are wire v1.
type Reading struct {
	Domain, Environment, Source, Name string
	Measured                          time.Time
	Value                             *int64
	Status                            string
}
type Envelope struct {
	Reading   Reading
	Signature []byte
}

func External() [17]string {
	return [17]string{"online", "messagesToday", "activeCalls", "cpu", "ram", "disk", "bandwidth", "storage", "connections", "alerts", "chat", "calls", "database", "r2", "sms", "email", "backup"}
}
func (p Pin) Valid() bool {
	if !label.MatchString(p.Environment) || !label.MatchString(p.Source) || p.MaxAge <= 0 || len(p.Key) != ed25519.PublicKeySize || bytes.Equal(p.Key, make([]byte, ed25519.PublicKeySize)) {
		return false
	}
	for _, n := range External() {
		if n == p.Name {
			return true
		}
	}
	return false
}
func (v Reading) matches(p Pin, at time.Time) bool {
	if !p.Valid() || v.Domain != domain || v.Name != p.Name || v.Environment != p.Environment || v.Source != p.Source || v.Measured.Location() != time.UTC || v.Measured.IsZero() || v.Measured.Nanosecond()%1000 != 0 || v.Measured.After(at) || at.Sub(v.Measured) > p.MaxAge {
		return false
	}
	switch v.Name {
	case "chat", "calls", "database", "r2", "sms", "email", "backup":
		return v.Value == nil && (v.Status == "ok" || v.Status == "warning" || v.Status == "down" || v.Status == "unknown")
	case "online", "messagesToday", "activeCalls", "cpu", "ram", "disk", "bandwidth", "storage", "connections", "alerts":
		return v.Status == "" && v.Value != nil && *v.Value >= 0 && *v.Value <= largest && (v.Name != "cpu" || *v.Value <= 100)
	}
	return false
}
func Verify(p Pin, v Reading, sig []byte) bool {
	if len(sig) != ed25519.SignatureSize || !v.matches(p, time.Now()) {
		return false
	}
	raw, err := json.Marshal(v)
	return err == nil && ed25519.Verify(p.Key, raw, sig)
}

// Open accepts only the original compact encoding. A private transport must
// also bound frame size before buffering; neither source nor age is negotiable.
func Open(p Pin, packet []byte) (Envelope, error) {
	if len(packet) == 0 || len(packet) > MaxPacket {
		return Envelope{}, rejected
	}
	raw := bytes.Clone(packet)
	var e Envelope
	if json.Unmarshal(raw, &e) != nil || !Verify(p, e.Reading, e.Signature) {
		return Envelope{}, rejected
	}
	canonical, err := json.Marshal(e)
	if err != nil || !bytes.Equal(canonical, raw) {
		return Envelope{}, rejected
	}
	return e, nil
}
