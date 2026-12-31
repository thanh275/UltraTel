package host

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"time"
	"unicode/utf8"
)

// ReleasePins must come from the trusted external supervisor, independently
// of the manifest and its signature. The supervisor authenticates the key.
type ReleasePins struct {
	Environment, Role, Tree string
	Edition                 uint64
	Key                     ed25519.PublicKey
}

// ReleaseManifest field order and JSON names define the signed wire format.
type ReleaseManifest struct {
	Domain          string  `json:"domain"`
	Environment     string  `json:"environment"`
	Role            string  `json:"role"`
	Tree            string  `json:"tree"`
	InputsSHA256    string  `json:"inputs_sha256"`
	Edition         uint64  `json:"edition"`
	From            int64   `json:"from"`
	Until           int64   `json:"until"`
	Origins         Origins `json:"origins"`
	Identity        string  `json:"identity"`
	Database        string  `json:"database"`
	DatabaseHost    string  `json:"database_host"`
	DatabaseAddress string  `json:"database_address"`
	DatabasePort    uint16  `json:"database_port"`
	CatalogSHA256   string  `json:"catalog_sha256"`
}

var errInvalidRelease = errors.New("invalid release")

func validReleaseRole(role string) bool {
	switch role {
	case "chat", "owner", "archive", "expiry", "collection", "control":
		return true
	}
	return false
}

func validReleaseDigest(s string) bool {
	if len(s) != 64 {
		return false
	}
	nonzero := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
		nonzero = nonzero || c != '0'
	}
	return nonzero
}

func validReleaseKey(key [ed25519.PublicKeySize]byte) bool {
	// Reject noncanonical y coordinates and small-order points of either sign.
	key[31] &= 0x7f
	y := hex.EncodeToString(key[:])
	if key[0] >= 0xec && y[2:] == strings.Repeat("ff", 30)+"7f" {
		return false
	}
	switch y {
	case strings.Repeat("00", 32), "01" + strings.Repeat("00", 31),
		"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
		"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a":
		return false
	}
	return true
}

func (m ReleaseManifest) validDatabase() bool {
	if !postgresIdentifier.MatchString(m.Database) || !validOriginHost(m.DatabaseHost) || m.DatabasePort == 0 {
		return false
	}
	o := m.Origins
	https, wss := "https://"+m.DatabaseHost, "wss://"+m.DatabaseHost
	if o.API == https || o.Web == https || o.Owner == https || o.Socket == wss || o.RTC == wss ||
		strings.HasPrefix(o.TURN, "turns:"+m.DatabaseHost+":") {
		return false
	}
	addr, err := netip.ParseAddr(m.DatabaseAddress)
	return err == nil && addr.IsValid() && addr == addr.Unmap() && addr.Zone() == "" &&
		addr.String() == m.DatabaseAddress && !addr.IsUnspecified() && !addr.IsMulticast() &&
		(addr.IsPrivate() || addr.IsLoopback())
}

func validReleaseHeader(p ReleasePins, body []byte, now time.Time) bool {
	return len(body) > 0 && len(body) <= 16<<10 &&
		len(p.Key) == ed25519.PublicKeySize && originEnvironment.MatchString(p.Environment) &&
		validReleaseRole(p.Role) && validReleaseDigest(p.Tree) && p.Edition != 0 &&
		!now.IsZero() && now.UTC().Year() >= 1970 && now.UTC().Year() <= 9999
}

func validReleaseEncoding(key [ed25519.PublicKeySize]byte, body []byte) bool {
	return validReleaseKey(key) && utf8.Valid(body)
}

// VerifyRelease verifies the exact json.Marshal bytes offline. It grants no
// access. Runtime provisioning must independently verify material and catalog
// digests, enforce TLS and role isolation, and check authority at every use.
func VerifyRelease(p ReleasePins, body, signature []byte, now time.Time) (ReleaseManifest, error) {
	if len(signature) != ed25519.SignatureSize || !validReleaseHeader(p, body, now) {
		return ReleaseManifest{}, errInvalidRelease
	}
	key := [ed25519.PublicKeySize]byte(p.Key)
	defer clear(key[:])
	sig := [ed25519.SignatureSize]byte(signature)
	defer clear(sig[:])
	body = bytes.Clone(body)
	defer clear(body)
	if !validReleaseEncoding(key, body) || !ed25519.Verify(key[:], body, sig[:]) {
		return ReleaseManifest{}, errInvalidRelease
	}
	return validateReleaseManifest(p, body, now)
}

func validateReleaseManifest(p ReleasePins, body []byte, now time.Time) (ReleaseManifest, error) {
	const maxUnix = 253402300799
	var m ReleaseManifest
	if json.Unmarshal(body, &m) != nil {
		return ReleaseManifest{}, errInvalidRelease
	}
	canonical, err := json.Marshal(m)
	defer clear(canonical)
	if err != nil || !bytes.Equal(body, canonical) {
		return ReleaseManifest{}, errInvalidRelease
	}
	if m.Domain != "ultratel.host.v1" || m.Identity != "A2G2" || m.Environment != p.Environment ||
		!validReleaseRole(m.Role) || m.Role != p.Role || !validReleaseDigest(m.Tree) || m.Tree != p.Tree ||
		m.Edition != p.Edition || !validReleaseDigest(m.InputsSHA256) || !validReleaseDigest(m.CatalogSHA256) ||
		m.From < 1 || m.Until > maxUnix || m.Until <= m.From || m.Until-m.From > 24*60*60 ||
		now.Unix() < m.From || now.Unix() >= m.Until || m.Origins.Validate(p.Environment) != nil ||
		!m.validDatabase() {
		return ReleaseManifest{}, errInvalidRelease
	}
	return m, nil
}
