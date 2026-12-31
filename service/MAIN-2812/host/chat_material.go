package host

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"slices"
	"time"
	"unicode/utf8"

	r "ultratel.local/chat/m5runtime"
)

// ChatMaterial defines the canonical signed chat input format.
type ChatMaterial struct {
	Domain           string `json:"domain"`
	PolicyRole       string `json:"policy_role"`
	ChatRole         string `json:"chat_role"`
	RoomsRole        string `json:"rooms_role"`
	CatalogSignature []byte `json:"catalog_signature"`
}

// NewChatDeployment requires a verified manifest, an independent catalog pin
// and independently authenticated handles exclusive to the chat role. The
// caller retains sole ownership until successful return and must release all
// resources on any failure. Success transfers ownership to the deployment.
func NewChatDeployment(ctx context.Context, m ReleaseManifest, inputs, catalog []byte, pin r.CatalogPin, stores ChatStores, provide func(context.Context, *r.CatalogTrust, *sql.DB) (ChatConnectors, error), current func() bool, revoked <-chan struct{}, closeRole func()) (Deployment, error) {
	if m.Role != "chat" || current == nil || revoked == nil || closeRole == nil ||
		stores.Prepare == nil || provide == nil || len(inputs) == 0 || len(inputs) > 16<<10 ||
		len(catalog) == 0 || len(catalog) > 1<<20 || len(pin.Key) != ed25519.PublicKeySize ||
		pin.Environment != m.Environment || "https://"+pin.OwnerHost != m.Origins.Owner {
		return Deployment{}, errInvalidRelease
	}
	active := func() bool {
		if !chatContextLive(ctx) {
			return false
		}
		select {
		case <-revoked:
			return false
		default:
		}
		now := time.Now().Unix()
		return now >= m.From && now < m.Until
	}
	live := func() (ok bool) {
		defer func() {
			if recover() != nil {
				ok = false
			}
		}()
		return active() && current() && active()
	}
	if !live() {
		return Deployment{}, errInvalidRelease
	}

	inputs = bytes.Clone(inputs)
	catalog = bytes.Clone(catalog)
	pin.Key = slices.Clone(pin.Key)
	pin.ReleaseHosts = slices.Clone(pin.ReleaseHosts)
	inputDigest := sha256.Sum256(inputs)
	catalogDigest := sha256.Sum256(catalog)
	if hex.EncodeToString(inputDigest[:]) != m.InputsSHA256 ||
		hex.EncodeToString(catalogDigest[:]) != m.CatalogSHA256 || !utf8.Valid(inputs) {
		return Deployment{}, errInvalidRelease
	}
	var material ChatMaterial
	if json.Unmarshal(inputs, &material) != nil {
		return Deployment{}, errInvalidRelease
	}
	canonical, err := json.Marshal(material)
	if err != nil || !bytes.Equal(inputs, canonical) || material.Domain != "ultratel.chat.v1" ||
		len(material.CatalogSignature) != ed25519.SignatureSize ||
		material.PolicyRole == material.ChatRole || material.PolicyRole == material.RoomsRole ||
		material.ChatRole == material.RoomsRole {
		return Deployment{}, errInvalidRelease
	}
	roles := [...]string{material.PolicyRole, material.ChatRole, material.RoomsRole}
	for i, db := range [...]*Postgres{&stores.Policy, &stores.Chat, &stores.Rooms} {
		if !postgresIdentifier.MatchString(roles[i]) || db.Role != roles[i] ||
			db.CA == nil || db.Client == nil || db.Current == nil {
			return Deployment{}, errInvalidRelease
		}
		db.CA = db.CA.Clone()
	}
	signature := bytes.Clone(material.CatalogSignature)
	if !live() {
		return Deployment{}, errInvalidRelease
	}
	if _, err := r.LoadCatalog(pin, catalog, signature); err != nil || !live() {
		return Deployment{}, errInvalidRelease
	}

	d := Deployment{
		Environment: m.Environment,
		Chat: &ChatDeployment{
			Process: ChatProcess{
				Environment: m.Environment,
				Origins:     m.Origins,
				CatalogPin:  pin,
				Catalog:     catalog,
				Signature:   signature,
				Revoked:     revoked,
			},
			Stores:  stores,
			Provide: provide,
		},
		Current: current,
		Revoked: revoked,
		Close:   closeRole,
	}
	if !bindsRelease(m, d, revoked) || !live() {
		return Deployment{}, errInvalidRelease
	}
	return d, nil
}
