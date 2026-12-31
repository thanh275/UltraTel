package host

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"
)

// SealRelease issues a staging delivery using independently supplied pins.
// The caller must clear the returned frame after use.
func SealRelease(p ReleasePins, m ReleaseManifest, inputs, catalog []byte, signer crypto.Signer, now time.Time) (frame []byte, err error) {
	defer func() {
		if recover() != nil || err != nil {
			clear(frame)
			frame = nil
			err = errInvalidRelease
		}
	}()
	if p.Environment != "staging" || len(p.Key) != ed25519.PublicKeySize || ownerNil(signer) ||
		len(inputs) == 0 || len(inputs) > 4<<20 || len(catalog) == 0 || len(catalog) > 4<<20 ||
		(p.Role == "chat" && (len(inputs) > 16<<10 || len(catalog) > 1<<20)) {
		return nil, errInvalidRelease
	}
	p.Key = bytes.Clone(p.Key)
	defer clear(p.Key)
	inputs = bytes.Clone(inputs)
	defer clear(inputs)
	catalog = bytes.Clone(catalog)
	defer clear(catalog)
	inputDigest := sha256.Sum256(inputs)
	defer clear(inputDigest[:])
	catalogDigest := sha256.Sum256(catalog)
	defer clear(catalogDigest[:])
	if m.InputsSHA256 != hex.EncodeToString(inputDigest[:]) || m.CatalogSHA256 != hex.EncodeToString(catalogDigest[:]) {
		return nil, errInvalidRelease
	}
	body, err := json.Marshal(m)
	defer clear(body)
	if err != nil || !validReleaseHeader(p, body, now) || !validReleaseEncoding([ed25519.PublicKeySize]byte(p.Key), body) {
		return nil, errInvalidRelease
	}
	validated, err := validateReleaseManifest(p, body, now)
	if err != nil || validated != m {
		return nil, errInvalidRelease
	}
	public, ok := signer.Public().(ed25519.PublicKey)
	if !ok || !bytes.Equal(public, p.Key) {
		return nil, errInvalidRelease
	}
	message := bytes.Clone(body)
	defer clear(message)
	signed, err := signer.Sign(rand.Reader, message, crypto.Hash(0))
	if err != nil || len(signed) != ed25519.SignatureSize {
		return nil, errInvalidRelease
	}
	signature := [ed25519.SignatureSize]byte(signed)
	defer clear(signature[:])
	verified, err := VerifyRelease(p, body, signature[:], now)
	if err != nil || verified != m {
		return nil, errInvalidRelease
	}
	return DeliveryFrame(ReleaseDelivery{Body: body, Signature: signature[:], Inputs: inputs, Catalog: catalog})
}
