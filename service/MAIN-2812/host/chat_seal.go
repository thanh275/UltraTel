package host

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"time"

	r "ultratel.local/chat/m5runtime"
)

// SealChat is for an approved offline staging caller with independently
// authenticated pins and a trusted editorial signer separate from the issuer.
// The manifest is untrusted and checked before either signer signs. The caller
// must approve the catalog content and clear the returned frame after use.
func SealChat(p ReleasePins, pin r.CatalogPin, m ReleaseManifest, mat ChatMaterial, catalog r.Catalog, issuer, editorial crypto.Signer, at time.Time) (frame []byte, err error) {
	defer func() {
		if recover() != nil || err != nil {
			clear(frame)
			frame = nil
			err = errInvalidRelease
		}
	}()
	if p.Environment != "staging" || p.Role != "chat" || at.Location() != time.UTC ||
		len(p.Key) != ed25519.PublicKeySize || len(pin.Key) != ed25519.PublicKeySize ||
		ownerNil(issuer) || ownerNil(editorial) || m.Tree != p.Tree ||
		m.InputsSHA256 != "" || m.CatalogSHA256 != "" || len(mat.CatalogSignature) != 0 ||
		pin.Environment != p.Environment || "https://"+pin.OwnerHost != m.Origins.Owner ||
		catalog.Domain != "UltraTel/D1/catalog/v1" || catalog.Environment != pin.Environment ||
		pin.Edition == 0 || catalog.Edition != pin.Edition || catalog.From <= 0 ||
		catalog.Until <= catalog.From || catalog.Until > 253402300799 ||
		at.Unix() < catalog.From || at.Unix() >= catalog.Until ||
		mat.Domain != "ultratel.chat.v1" || mat.PolicyRole == mat.ChatRole ||
		mat.PolicyRole == mat.RoomsRole || mat.ChatRole == mat.RoomsRole ||
		!postgresIdentifier.MatchString(mat.PolicyRole) || !postgresIdentifier.MatchString(mat.ChatRole) ||
		!postgresIdentifier.MatchString(mat.RoomsRole) {
		return nil, errInvalidRelease
	}
	p.Key = bytes.Clone(p.Key)
	defer clear(p.Key)
	pin.Key = slices.Clone(pin.Key)
	defer clear(pin.Key)
	pin.ReleaseHosts = slices.Clone(pin.ReleaseHosts)
	defer clear(pin.ReleaseHosts)
	if bytes.Equal(p.Key, pin.Key) || !validReleaseKey([ed25519.PublicKeySize]byte(pin.Key)) {
		return nil, errInvalidRelease
	}

	// Use fixed-width digest placeholders to validate the entire manifest
	// before editorial signing. SealRelease checks the final digests again.
	preflight := m
	preflight.InputsSHA256, preflight.CatalogSHA256 = p.Tree, p.Tree
	header, err := json.Marshal(preflight)
	defer clear(header)
	if err != nil || !validReleaseHeader(p, header, at) || !validReleaseEncoding([ed25519.PublicKeySize]byte(p.Key), header) {
		return nil, errInvalidRelease
	}
	if checked, err := validateReleaseManifest(p, header, at); err != nil || checked != preflight {
		return nil, errInvalidRelease
	}
	body, err := json.Marshal(catalog)
	defer clear(body)
	if err != nil || len(body) == 0 || len(body) > 1<<20 {
		return nil, errInvalidRelease
	}
	if public, ok := issuer.Public().(ed25519.PublicKey); !ok || !bytes.Equal(public, p.Key) {
		return nil, errInvalidRelease
	}
	if public, ok := editorial.Public().(ed25519.PublicKey); !ok || !bytes.Equal(public, pin.Key) {
		return nil, errInvalidRelease
	}
	message := bytes.Clone(body)
	defer clear(message)
	signed, err := editorial.Sign(rand.Reader, message, crypto.Hash(0))
	if err != nil || len(signed) != ed25519.SignatureSize {
		return nil, errInvalidRelease
	}
	signature := [ed25519.SignatureSize]byte(signed)
	defer clear(signature[:])
	if _, err := r.LoadCatalog(pin, body, signature[:]); err != nil {
		return nil, errInvalidRelease
	}
	mat.CatalogSignature = signature[:]
	inputs, err := json.Marshal(mat)
	defer clear(inputs)
	if err != nil || len(inputs) == 0 || len(inputs) > 16<<10 {
		return nil, errInvalidRelease
	}
	inputDigest := sha256.Sum256(inputs)
	defer clear(inputDigest[:])
	catalogDigest := sha256.Sum256(body)
	defer clear(catalogDigest[:])
	m.InputsSHA256 = hex.EncodeToString(inputDigest[:])
	m.CatalogSHA256 = hex.EncodeToString(catalogDigest[:])
	return SealRelease(p, m, inputs, body, issuer, at)
}
