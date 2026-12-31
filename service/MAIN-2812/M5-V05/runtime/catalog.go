package m5runtime

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/json"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"ultratel.local/chat/internal/admin"
)

// Offline editorial approval binds the environment, purpose and both strings.
// Pin key, edition, hosts and environment in the supervisor, not the document.
// The detached signature covers exactly json.Marshal(Catalog), no trailing LF.
type Catalog struct {
	Domain      string        `json:"domain"`
	Environment string        `json:"environment"`
	Edition     uint64        `json:"edition"`
	From        int64         `json:"from"`
	Until       int64         `json:"until"`
	Builds      []Publication `json:"builds"`
	Texts       []Editorial   `json:"texts"`
}
type Publication struct {
	Platform string        `json:"platform"`
	Build    admin.Release `json:"build"`
}
type Editorial struct {
	Purpose string     `json:"purpose"`
	Text    admin.Pair `json:"text"`
}
type CatalogPin struct {
	Key                    ed25519.PublicKey
	Edition                uint64
	Environment, OwnerHost string
	ReleaseHosts           []string
}

// Controlled A1 index service. It must use the same keyed, versioned index
// as the metadata writer. No plaintext or unkeyed fallback in D1.
type PhoneDirectory interface {
	KeyedIndex(context.Context, string, string) (string, error)
}
type CatalogTrust struct {
	environment, ownerHost string
	from, until            time.Time
	texts                  map[Editorial]struct{}
	builds                 map[Publication]struct{}
	directory              PhoneDirectory
	invitations            bool
}

var _ admin.Trust = (*CatalogTrust)(nil)
var phoneDigits = regexp.MustCompile(`^\+?[0-9]{6,15}$`)
var releaseDomain = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)

func safeCopy(s string) bool {
	return len(s) > 0 && len(s) <= 2048 && utf8.ValidString(s) && strings.TrimSpace(s) == s && strings.IndexFunc(s, func(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) }) < 0
}
func allowedURL(raw string, hosts map[string]bool) bool {
	u, e := url.Parse(raw)
	if e != nil || !safeCopy(raw) || !strings.HasPrefix(raw, "https://") || u.User != nil || u.Opaque != "" || !hosts[u.Hostname()] || u.Host != u.Hostname() || u.String() != raw || strings.ContainsAny(raw, "?#\\") || strings.ContainsAny(u.Path, "?#\\") || u.RawPath != "" || !safeCopy(u.Path) {
		return false
	}
	for _, part := range strings.Split(u.Path, "/") {
		if part == "." || part == ".." {
			return false
		}
	}
	return true
}

// Load only verified immutable values; reject aliases, unknown fields, missing
// platforms and expired or rolled-back documents. Does not authorize a release.
func LoadCatalog(pin CatalogPin, body, signature []byte) (*CatalogTrust, error) {
	if len(pin.Key) != ed25519.PublicKeySize || bytes.Equal(pin.Key, make([]byte, ed25519.PublicKeySize)) || len(signature) != ed25519.SignatureSize || len(body) == 0 || len(body) > 1<<20 || pin.Edition == 0 || !label.MatchString(pin.Environment) || !releaseDomain.MatchString(pin.OwnerHost) || !ed25519.Verify(pin.Key, body, signature) {
		return nil, unavailable
	}
	var doc Catalog
	if json.Unmarshal(body, &doc) != nil {
		return nil, unavailable
	}
	canonical, e := json.Marshal(doc)
	if e != nil || !bytes.Equal(body, canonical) || doc.Domain != "UltraTel/D1/catalog/v1" || doc.Environment != pin.Environment || doc.Edition != pin.Edition || doc.From <= 0 || doc.Until <= doc.From || doc.Until > 253402300799 || len(doc.Builds) < 7 || len(doc.Texts) == 0 {
		return nil, unavailable
	}
	hosts := map[string]bool{}
	for _, h := range pin.ReleaseHosts {
		if len(h) > 253 || h == pin.OwnerHost || hosts[h] || !releaseDomain.MatchString(h) {
			return nil, unavailable
		}
		hosts[h] = true
	}
	v := &CatalogTrust{environment: doc.Environment, ownerHost: pin.OwnerHost, from: time.Unix(doc.From, 0), until: time.Unix(doc.Until, 0), texts: map[Editorial]struct{}{}, builds: map[Publication]struct{}{}}
	if !v.validAt(time.Now()) {
		return nil, unavailable
	}
	for _, entry := range doc.Texts {
		if _, dup := v.texts[entry]; dup || !safeCopy(entry.Text.VI) || !safeCopy(entry.Text.EN) {
			return nil, unavailable
		}
		switch entry.Purpose {
		case "release", "maintenance", "notice":
			v.texts[entry] = struct{}{}
		default:
			return nil, unavailable
		}
	}
	targets := map[string]bool{}
	for _, rec := range doc.Builds {
		switch rec.Platform {
		case "IP", "AN", "PA", "TA", "MC", "WN", "WB":
			targets[rec.Platform] = true
		default:
			return nil, unavailable
		}
		_, dup := v.builds[rec]
		_, ok := v.texts[Editorial{"release", rec.Build.Notes}]
		if dup || !ok || !allowedURL(rec.Build.URL, hosts) || !rec.Build.ValidVersions() || !safeCopy(rec.Build.Latest) || !safeCopy(rec.Build.Minimum) {
			return nil, unavailable
		}
		v.builds[rec] = struct{}{}
	}
	if len(targets) != 7 {
		return nil, unavailable
	}
	return v, nil
}

// A policy process needs only LoadCatalog. Give separate least-privilege
// copies to registration and private account lookup, never both capabilities.
func (v *CatalogTrust) ForOwner(directory PhoneDirectory) (*CatalogTrust, error) {
	if v == nil || directory == nil || v.invitations || v.directory != nil {
		return nil, unavailable
	}
	c := *v
	c.directory = directory
	return &c, nil
}
func (v *CatalogTrust) ForRegistration() (*CatalogTrust, error) {
	if v == nil || v.directory != nil || v.invitations {
		return nil, unavailable
	}
	c := *v
	c.invitations = true
	return &c, nil
}
func (v *CatalogTrust) validAt(at time.Time) bool {
	return v != nil && !at.Before(v.from) && at.Before(v.until)
}
func (v *CatalogTrust) SignedRelease(ctx context.Context, environment, platform string, r admin.Release) error {
	if ctx.Err() != nil || !v.validAt(time.Now()) || environment != v.environment {
		return unavailable
	}
	if _, ok := v.builds[Publication{platform, r}]; !ok {
		return unavailable
	}
	return nil
}
func (v *CatalogTrust) SafeText(ctx context.Context, purpose string, pair admin.Pair) error {
	if ctx.Err() != nil || !v.validAt(time.Now()) {
		return unavailable
	}
	if _, ok := v.texts[Editorial{purpose, pair}]; !ok {
		return unavailable
	}
	return nil
}
func (v *CatalogTrust) PhoneIndex(ctx context.Context, term string) (string, error) {
	if !v.validAt(time.Now()) || v.directory == nil || ctx.Err() != nil || !phoneDigits.MatchString(term) {
		return "", unavailable
	}
	key, e := v.directory.KeyedIndex(ctx, v.environment, term)
	if e != nil || ctx.Err() != nil || !digest.MatchString(key) || !v.validAt(time.Now()) {
		return "", unavailable
	}
	return key, nil
}

// Only a previously bound invitation can be consumed. The A1 caller must
// roll back the entire transaction on any error, including enrollment failure.
func (v *CatalogTrust) RedeemInvite(ctx context.Context, tx *sql.Tx, flow string) error {
	if tx == nil || ctx.Err() != nil || !v.validAt(time.Now()) || !v.invitations || !label.MatchString(flow) {
		return unavailable
	}
	const use = `UPDATE d1.invite_grants SET consumed=clock_timestamp()
 WHERE environment=$1 AND flow_id=$2 AND consumed IS NULL AND revoked IS NULL
 AND issued<=clock_timestamp() AND expires>clock_timestamp()
 AND EXISTS(SELECT FROM d1.control WHERE singleton AND environment=$1)`
	res, err := tx.ExecContext(ctx, use, v.environment, flow)
	if err != nil {
		return unavailable
	}
	n, err := res.RowsAffected()
	if err != nil || n != 1 {
		return unavailable
	}
	return nil
}
