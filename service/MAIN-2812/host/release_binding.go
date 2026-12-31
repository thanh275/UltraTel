package host

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"reflect"
)

// bindsRelease compares a verified manifest with an independently acquired
// deployment. The external issuer must prove the signed role from immutable
// inputs. Launch and its runners must still validate callbacks, authenticate
// the chat catalog and enforce authority at each use.
func bindsRelease(m ReleaseManifest, d Deployment, revoked <-chan struct{}) bool {
	if d.Environment != m.Environment || d.Close == nil || d.Current == nil ||
		revoked == nil || d.Revoked != revoked ||
		(d.Chat != nil) != (m.Role == "chat") ||
		(d.Private != nil) != (m.Role == "owner") ||
		(d.Archive != nil) != (m.Role == "archive") ||
		(d.Expiry != nil) != (m.Role == "expiry") ||
		(d.Collection != nil) != (m.Role == "collection") ||
		(d.Control != nil) != (m.Role == "control") {
		return false
	}

	matchesDatabase := func(db Postgres) bool {
		return db.Environment == m.Environment && db.Address.String() == m.DatabaseAddress &&
			db.Database == m.Database && db.ServerName == m.DatabaseHost &&
			db.Port == m.DatabasePort && postgresIdentifier.MatchString(db.Role)
	}

	switch m.Role {
	case "chat":
		p, stores := d.Chat.Process, d.Chat.Stores
		pin := p.CatalogPin
		if p.Environment != m.Environment || !reflect.DeepEqual(p.Origins, m.Origins) ||
			(p.Revoked != nil && p.Revoked != revoked) || p.Bind != nil ||
			stores.Prepare == nil || d.Chat.Provide == nil ||
			!matchesDatabase(stores.Policy) || !matchesDatabase(stores.Chat) ||
			!matchesDatabase(stores.Rooms) || stores.Policy.Role == stores.Chat.Role ||
			stores.Policy.Role == stores.Rooms.Role || stores.Chat.Role == stores.Rooms.Role ||
			pin.Environment != m.Environment || "https://"+pin.OwnerHost != m.Origins.Owner ||
			pin.Edition == 0 || len(p.Signature) != ed25519.SignatureSize ||
			len(pin.Key) != ed25519.PublicKeySize {
			return false
		}
		digest := sha256.Sum256(p.Catalog)
		return hex.EncodeToString(digest[:]) == m.CatalogSHA256
	case "owner":
		p := d.Private.Owner
		return p.Environment == m.Environment && reflect.DeepEqual(p.Origins, m.Origins)
	case "archive":
		return d.Archive.Environment == m.Environment &&
			(d.Archive.Backup != nil) != (d.Archive.Restore != nil)
	case "expiry":
		return d.Expiry.Environment == m.Environment && matchesDatabase(d.Expiry.Database)
	case "collection":
		return d.Collection.Environment == m.Environment
	case "control":
		return d.Control.Environment == m.Environment &&
			(d.Control.Dispatch != nil) != (d.Control.Backup != nil)
	default:
		return false
	}
}
