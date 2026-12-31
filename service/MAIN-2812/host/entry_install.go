package host

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"math"
	"time"

	"ultratel.local/chat/internal/identity"
)

// InstallationCertificate is issued after independent device attestation.
// A submitted device_public_id is only an alias. It never selects a key.
type InstallationCertificate struct {
	Environment, Origin, Device, Installation, Lifetime string
	Platform                                            identity.Platform
	Serial                                              uint64
	Point                                               [65]byte
	PublicIDHash                                        [32]byte
	FromMicros, UntilMicros                             int64
}

type InstallationTrust struct {
	Origin      string
	Pin         [ed25519.PublicKeySize]byte
	MaxLifetime time.Duration
	Current     func() bool
}

type deviceCertificate struct {
	Domain       string
	Installation InstallationCertificate
}

func InstallationBytes(c InstallationCertificate) ([]byte, error) {
	if c.Environment != "staging" || !validDeviceURI(c.Origin+"/v1/auth/start", false) ||
		!otpBudgetID.MatchString(c.Device) || !otpBudgetID.MatchString(c.Installation) || !otpBudgetID.MatchString(c.Lifetime) ||
		!c.Platform.Mobile() && !c.Platform.Desktop() || c.Serial == 0 || c.Serial > math.MaxInt64 ||
		c.PublicIDHash == [32]byte{} || c.FromMicros <= 0 || c.UntilMicros > 253402300799999999 || c.UntilMicros <= c.FromMicros || c.Point[0] != 4 {
		return nil, identity.Denied
	}
	if _, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), c.Point[:]); err != nil {
		return nil, identity.Denied
	}
	return json.Marshal(deviceCertificate{"ut.installation.v1", c})
}

// A transaction-local monotonic floor. Issuer callbacks, signature
// verification and unique-index waits may cross either time boundary.
type installWindow struct {
	ctx         context.Context
	tx          *sql.Tx
	first, last time.Time
}

func (w *installWindow) sample() bool {
	at, err := admissionClock(w.ctx, w.tx)
	if err != nil || at.Before(w.last) {
		return false
	}
	if w.first.IsZero() {
		w.first = at
	}
	w.last = at
	return true
}
func (w *installWindow) active(c InstallationCertificate) bool {
	return !w.first.IsZero() && w.first.UnixMicro() >= c.FromMicros && w.last.UnixMicro() < c.UntilMicros && w.ctx.Err() == nil
}
func (w *installWindow) check(t InstallationTrust, c InstallationCertificate) bool {
	return t.Current != nil && w.sample() && w.active(c) && t.Current() && w.sample() && w.active(c)
}

func (t InstallationTrust) verify(c InstallationCertificate, sig []byte, w *installWindow) ([]byte, error) {
	body, err := InstallationBytes(c)
	if err != nil || len(body) > 4096 || !validReleaseKey(t.Pin) || t.Origin != c.Origin ||
		t.MaxLifetime <= 0 || c.UntilMicros-c.FromMicros > t.MaxLifetime.Microseconds() ||
		!w.check(t, c) || !ed25519.Verify(t.Pin[:], body, sig) || !w.check(t, c) {
		return nil, identity.Denied
	}
	return body, nil
}

func admissionClock(ctx context.Context, tx *sql.Tx) (time.Time, error) {
	var now time.Time
	if ownerNil(ctx) || ctx.Err() != nil || tx == nil ||
		tx.QueryRowContext(ctx, `SELECT clock_timestamp() WHERE NOT pg_catalog.pg_is_in_recovery() AND current_setting('transaction_isolation')='serializable'`).Scan(&now) != nil ||
		now.IsZero() || ctx.Err() != nil {
		return time.Time{}, identity.Unavailable
	}
	return now.UTC(), nil
}

// Register is an issuer-side operation, never callable through EntryRoutes.
// A rotation needs a separately authorized retirement of the previous key.
// Tombstones and the maximum installation serial must survive rotation.
func (t InstallationTrust) Register(ctx context.Context, tx *sql.Tx, c InstallationCertificate, sig []byte) error {
	if len(sig) != ed25519.SignatureSize {
		return identity.Denied
	}
	w := installWindow{ctx: ctx, tx: tx}
	if !w.sample() {
		return identity.Unavailable
	}
	sig = bytes.Clone(sig)
	body, err := t.verify(c, sig, &w)
	if err != nil || ownerNil(ctx) || ctx.Err() != nil || tx == nil {
		return identity.Denied
	}
	var revision uint64
	if tx.QueryRowContext(ctx, `SELECT revision FROM d1.control WHERE singleton AND environment=$1 FOR UPDATE`, c.Environment).Scan(&revision) != nil || revision == 0 {
		return identity.Unavailable
	}
	if !w.check(t, c) {
		return identity.Expired
	}
	key := sha256.Sum256(c.Point[:])
	hash := sha256.Sum256(body)
	const insert = `INSERT INTO authority.entry_device_key
  (environment,key_id,device,installation,serial,certificate,certificate_hash,signature,not_before,not_after)
 SELECT $1,$2,$3,$4,$5,$6,$7,$8,$9,$10 WHERE NOT EXISTS
 (SELECT FROM authority.entry_device_key WHERE environment=$1 AND installation=$4 AND (serial>=$5 OR device<>$3))
 ON CONFLICT DO NOTHING`
	result, err := tx.ExecContext(ctx, insert, c.Environment, key[:], c.Device, c.Installation, c.Serial, body, hash[:], sig,
		time.UnixMicro(c.FromMicros).UTC(), time.UnixMicro(c.UntilMicros).UTC())
	if err != nil || result == nil || !w.check(t, c) {
		return identity.Unavailable
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		return identity.Stale
	}
	// The insert can wait on a uniqueness conflict. Close the operation
	// under the same issuer and active primary window after any wait.
	if !w.check(t, c) {
		return identity.Expired
	}
	return nil
}

func (t InstallationTrust) lock(ctx context.Context, tx *sql.Tx, key [32]byte) (InstallationCertificate, error) {
	var zero InstallationCertificate
	w := installWindow{ctx: ctx, tx: tx}
	if key == [32]byte{} || t.Current == nil || !w.sample() || !t.Current() || !w.sample() {
		return zero, identity.Denied
	}
	const q = `SELECT device,installation,serial,certificate,certificate_hash,signature,not_before,not_after
 FROM authority.lock_entry_key('staging',$1)`
	var device, installation string
	var serial uint64
	var body, hash, sig []byte
	var from, until time.Time
	if tx.QueryRowContext(ctx, q, key[:]).Scan(&device, &installation, &serial, &body, &hash, &sig, &from, &until) != nil ||
		len(body) == 0 || len(body) > 4096 || len(sig) != ed25519.SignatureSize || !w.sample() || w.first.Before(from) || !w.last.Before(until) {
		return zero, identity.Denied
	}
	var cert deviceCertificate
	if json.Unmarshal(body, &cert) != nil {
		return zero, identity.Denied
	}
	c := cert.Installation
	exact, err := t.verify(c, sig, &w)
	actual := sha256.Sum256(body)
	if err != nil || !bytes.Equal(exact, body) || !bytes.Equal(actual[:], hash) || sha256.Sum256(c.Point[:]) != key ||
		c.Serial != serial || c.Device != device || c.Installation != installation || from.UnixMicro() != c.FromMicros || until.UnixMicro() != c.UntilMicros {
		return zero, identity.Denied
	}
	// Current may block. No issuer callback may follow this clock sample.
	if !w.check(t, c) || !w.last.Before(until) {
		return zero, identity.Expired
	}
	return c, nil
}
