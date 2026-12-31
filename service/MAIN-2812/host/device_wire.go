package host

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"math/big"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// DeviceRequest carries the exact request bytes bound by a staging proof.
type DeviceRequest struct {
	Family, Operation, Method, URI, Key, Bearer, Flow, Receipt string
	Body                                                       []byte
}

// DeviceToken identifies a replay unit by KeyID and Nonce together.
type DeviceToken struct {
	KeyID, Nonce [32]byte
	Issued       int64
}

func recoverDeviceError(token *DeviceToken, err *error) {
	if recover() != nil {
		*token, *err = DeviceToken{}, errInvalidRelease
	}
}

func decodeDeviceField(value string) ([]byte, bool) {
	encoding := base64.RawURLEncoding.Strict()
	decoded, err := encoding.DecodeString(value)
	if err != nil || encoding.EncodeToString(decoded) != value {
		clear(decoded)
		return nil, false
	}
	return decoded, true
}

func validDeviceSignature(sig []byte) bool {
	if len(sig) < 8 || len(sig) > 72 {
		return false
	}
	var pair struct{ R, S *big.Int }
	rest, err := asn1.Unmarshal(sig, &pair)
	if err != nil || len(rest) != 0 || pair.R == nil || pair.S == nil {
		return false
	}
	order := elliptic.P256().Params().N
	if pair.R.Sign() <= 0 || pair.S.Sign() <= 0 || pair.R.Cmp(order) >= 0 || pair.S.Cmp(order) >= 0 {
		return false
	}
	canonical, err := asn1.Marshal(pair)
	defer clear(canonical)
	return err == nil && bytes.Equal(canonical, sig)
}

func decodeDeviceToken(value string) (DeviceToken, []byte, error) {
	if len(value) > 202 || strings.Count(value, ".") != 4 {
		return DeviceToken{}, nil, errInvalidRelease
	}
	parts := strings.Split(value, ".")
	if parts[0] != "utd1" || len(parts[1]) != 43 || len(parts[2]) != 43 ||
		len(parts[3]) == 0 || len(parts[3]) > 12 || len(parts[4]) < 11 || len(parts[4]) > 96 {
		return DeviceToken{}, nil, errInvalidRelease
	}
	issued, err := strconv.ParseInt(parts[3], 10, 64)
	if err != nil || issued < 1 || issued > 253402300799 || strconv.FormatInt(issued, 10) != parts[3] {
		return DeviceToken{}, nil, errInvalidRelease
	}
	token := DeviceToken{Issued: issued}
	for i, dst := range []*[32]byte{&token.KeyID, &token.Nonce} {
		field, ok := decodeDeviceField(parts[i+1])
		if !ok || len(field) != len(dst) {
			clear(field)
			return DeviceToken{}, nil, errInvalidRelease
		}
		copy(dst[:], field)
		clear(field)
		if *dst == [32]byte{} {
			return DeviceToken{}, nil, errInvalidRelease
		}
	}
	sig, ok := decodeDeviceField(parts[4])
	if !ok || !validDeviceSignature(sig) {
		clear(sig)
		return DeviceToken{}, nil, errInvalidRelease
	}
	return token, sig, nil
}

// ParseDeviceToken returns untrusted lookup hints only.
func ParseDeviceToken(value string) (token DeviceToken, err error) {
	defer recoverDeviceError(&token, &err)
	token, sig, err := decodeDeviceToken(value)
	clear(sig)
	return token, err
}

func validDeviceMetadata(value string, limit int) bool {
	if len(value) > limit {
		return false
	}
	for i := 0; i < len(value); i++ {
		if value[i] < '!' || value[i] > '~' || value[i] == ',' {
			return false
		}
	}
	return true
}

// Requests are signed over their original bytes. Reject path aliases and
// non-canonical authorities without normalizing the signed request.
func validDeviceURI(raw string, allowQuery bool) bool {
	if len(raw) > 8192 || !strings.HasPrefix(raw, "https://") || strings.ContainsAny(raw, "#\\\"<>^`{|}") {
		return false
	}
	for i := range len(raw) {
		if raw[i] < '!' || raw[i] > '~' {
			return false
		}
	}
	u, err := url.ParseRequestURI(raw)
	if err != nil || u.Scheme != "https" || u.Opaque != "" || u.User != nil || u.ForceQuery ||
		!validOriginHost(u.Hostname()) || !strings.HasPrefix(u.Path, "/v1/") || u.RawPath != "" ||
		u.EscapedPath() != u.Path || u.String() != raw || (!allowQuery && u.RawQuery != "") {
		return false
	}
	host := u.Hostname()
	if port := u.Port(); port != "" {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 || strconv.FormatUint(n, 10) != port {
			return false
		}
		host += ":" + port
	}
	if host != u.Host {
		return false
	}
	for _, segment := range strings.Split(u.Path[1:], "/") {
		if segment == "" || segment == "." || segment == ".." {
			return false
		}
		for i := range len(segment) {
			c := segment[i]
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
				c == '_' || c == '-' || c == '.' || c == '~') {
				return false
			}
		}
	}
	if u.RawQuery == "" {
		return true
	}
	query, err := url.ParseQuery(u.RawQuery)
	if err != nil || len(query) == 0 || len(query) != 1+strings.Count(u.RawQuery, "&") {
		return false
	}
	for k, values := range query {
		if k == "" || len(values) != 1 || !validDeviceMetadata(k, 256) || !utf8.ValidString(values[0]) {
			return false
		}
		for _, r := range values[0] {
			if r < 32 || r == 127 || r == '\\' {
				return false
			}
		}
	}
	return true
}

func validDeviceRequest(in DeviceRequest) bool {
	if len(in.Operation) > 64 || len(in.Body) > 4<<20 || !utf8.Valid(in.Body) ||
		!validDeviceMetadata(in.Key, 256) || !validDeviceMetadata(in.Bearer, 8192) ||
		!validDeviceMetadata(in.Flow, 8192) || !validDeviceMetadata(in.Receipt, 8192) {
		return false
	}
	switch in.Family {
	case "entry":
		if in.Key == "" {
			return false
		}
		switch in.Operation {
		case "changeIdentity":
			if in.Method != "PATCH" {
				return false
			}
		case "startAuth", "sendOTP", "checkOTP", "register", "createQR", "approveQR",
			"claimQR", "cancelAuth", "unlock", "restart", "beginEdit", "refreshLocked", "restartAccount":
			if in.Method != "POST" {
				return false
			}
		default:
			return false
		}
	case "session":
		if in.Operation != "" || in.Bearer == "" || in.Flow != "" || in.Receipt != "" {
			return false
		}
		switch in.Method {
		case "GET", "POST", "PATCH", "PUT", "DELETE":
		default:
			return false
		}
	default:
		return false
	}
	return validDeviceURI(in.URI, in.Family == "session" && in.Method == "GET")
}

func deviceRequestDigest(in DeviceRequest, token DeviceToken) [32]byte {
	h := sha256.New()
	h.Write([]byte("UTDEVICE1"))
	field := func(value []byte) {
		var size [4]byte
		binary.BigEndian.PutUint32(size[:], uint32(len(value)))
		h.Write(size[:])
		h.Write(value)
	}
	text := func(value string) {
		buf := []byte(value)
		defer clear(buf)
		field(buf)
	}
	hashed := func(value []byte) {
		digest := sha256.Sum256(value)
		defer clear(digest[:])
		field(digest[:])
	}
	credential := func(value string) {
		buf := []byte(value)
		defer clear(buf)
		hashed(buf)
	}
	text("staging")
	text(in.Family)
	text(in.Operation)
	text(in.Method)
	text(in.URI)
	text(in.Key)
	field(token.KeyID[:])
	field(token.Nonce[:])
	text(strconv.FormatInt(token.Issued, 10))
	hashed(in.Body)
	credential(in.Bearer)
	credential(in.Flow)
	credential(in.Receipt)
	var digest [32]byte
	h.Sum(digest[:0])
	return digest
}

// VerifyDeviceRequest checks a staging proof against an independently registered
// hardware-protected key. The caller must enforce origin, action and credential
// policy and atomically consume (KeyID, Nonce) before granting access.
func VerifyDeviceRequest(in DeviceRequest, value string, point []byte, now time.Time, current func() bool) (token DeviceToken, err error) {
	defer recoverDeviceError(&token, &err)
	if current == nil || now.Location() != time.UTC || !current() || len(point) != 65 || point[0] != 4 || !validDeviceRequest(in) {
		return DeviceToken{}, errInvalidRelease
	}
	token, sig, err := decodeDeviceToken(value)
	defer clear(sig)
	seconds := now.UTC().Unix()
	if err != nil || seconds > 253402300799 || token.Issued > seconds || seconds-token.Issued >= 30 {
		return DeviceToken{}, errInvalidRelease
	}
	key := [65]byte(point)
	defer clear(key[:])
	if sha256.Sum256(key[:]) != token.KeyID || !current() {
		return DeviceToken{}, errInvalidRelease
	}
	public, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), key[:])
	if !current() || err != nil || public == nil {
		return DeviceToken{}, errInvalidRelease
	}
	digest := deviceRequestDigest(in, token)
	defer clear(digest[:])
	if !current() {
		return DeviceToken{}, errInvalidRelease
	}
	verified := ecdsa.VerifyASN1(public, digest[:], sig)
	if !current() || !verified {
		return DeviceToken{}, errInvalidRelease
	}
	return token, nil
}
