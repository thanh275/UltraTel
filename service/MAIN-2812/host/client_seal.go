package host

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"strconv"
	"strings"
	"time"
)

// ClientRelease field order and JSON names define the signed wire format.
type ClientRelease struct {
	Domain      string `json:"domain"`
	Environment string `json:"environment"`
	Platform    string `json:"platform"`
	Build       string `json:"build"`
	Origin      string `json:"origin"`
	Revision    string `json:"revision"`
	From        string `json:"from"`
	Until       string `json:"until"`
}

func validClientBuild(build string) bool {
	// The signed installation has a build number. The update policy
	// compares the separate three-component semantic version only.
	// Four uint31 values need up to ten decimal digits each, plus
	// two dots and the build separator. Parse each part independently.
	const maxBuildLength = 4*10 + 3
	if len(build) < 7 || len(build) > maxBuildLength {
		return false
	}
	version, code, found := strings.Cut(build, "+")
	n, err := strconv.ParseUint(code, 10, 31)
	if !found || err != nil || n == 0 || strconv.FormatUint(n, 10) != code {
		return false
	}
	parts := strings.Split(version, ".")
	if len(parts) != 3 {
		return false
	}
	for _, part := range parts {
		n, err := strconv.ParseUint(part, 10, 31)
		if err != nil || strconv.FormatUint(n, 10) != part {
			return false
		}
	}
	return true
}

func clientPositiveDecimal(s string) int64 {
	if len(s) == 0 || len(s) > 16 || s[0] == '0' {
		return 0
	}
	n, err := strconv.ParseUint(s, 10, 53)
	if err != nil || strconv.FormatUint(n, 10) != s {
		return 0
	}
	return int64(n)
}

func validClientRelease(record ClientRelease, now time.Time) bool {
	if record.Domain != "ultratel.client.v1" || record.Environment != "staging" || now.IsZero() {
		return false
	}
	switch record.Platform {
	case "IP", "PA", "AN", "TA", "MC", "WN", "WB":
	default:
		return false
	}
	host, ok := strings.CutPrefix(record.Origin, "https://")
	if !ok || !validOriginHost(host) || !validClientBuild(record.Build) || clientPositiveDecimal(record.Revision) == 0 {
		return false
	}
	from := clientPositiveDecimal(record.From)
	until := clientPositiveDecimal(record.Until)
	current := now.UTC().Unix()
	return from > 0 && from <= current && current < until && until <= 253402300799 && until <= from+86400
}

// SealClient issues a staging client release with an offline signer.
// The caller supplies the trusted public key independently of the signer.
func SealClient(p ed25519.PublicKey, record ClientRelease, signer crypto.Signer, now time.Time) (body, signature []byte, digest [32]byte, err error) {
	defer func() {
		if recover() != nil || err != nil {
			clear(body)
			clear(signature)
			body, signature, digest, err = nil, nil, [32]byte{}, errInvalidRelease
		}
	}()
	if len(p) != ed25519.PublicKeySize || ownerNil(signer) || !validClientRelease(record, now) {
		return nil, nil, [32]byte{}, errInvalidRelease
	}
	key := [ed25519.PublicKeySize]byte(p)
	defer clear(key[:])
	if !validReleaseKey(key) {
		return nil, nil, [32]byte{}, errInvalidRelease
	}
	public, ok := signer.Public().(ed25519.PublicKey)
	if !ok || !bytes.Equal(public, key[:]) {
		return nil, nil, [32]byte{}, errInvalidRelease
	}
	body, err = json.Marshal(record)
	if err != nil {
		return nil, nil, [32]byte{}, errInvalidRelease
	}
	message := bytes.Clone(body)
	defer clear(message)
	signed, signErr := signer.Sign(rand.Reader, message, crypto.Hash(0))
	if signErr != nil || len(signed) != ed25519.SignatureSize {
		err = errInvalidRelease
		return
	}
	signature = bytes.Clone(signed)
	if !ed25519.Verify(key[:], body, signature) {
		err = errInvalidRelease
		return
	}
	return body, signature, sha256.Sum256(body), nil
}
