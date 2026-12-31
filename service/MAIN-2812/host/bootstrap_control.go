package host

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"time"

	"ultratel.local/chat/internal/admin"
	r "ultratel.local/chat/m5runtime"
)

const bootstrapSchemaSHA256 = "7788d24f874259ec75168c1f2a7d1f87266546d3966decd3f7fc04fbfce99d4a"

var (
	ErrBootstrapFailed        = errors.New("control bootstrap failed")
	ErrBootstrapCommitUnknown = errors.New("control bootstrap commit outcome unknown")
)

// BootstrapControlClaim binds the exact approved inputs and database identity.
type BootstrapControlClaim struct {
	Environment, Role, Database, OwnerHost      string
	CatalogSHA256, SettingsSHA256, SchemaSHA256 string
}

// BootstrapControlInput supplies the offline administrator's explicit inputs.
type BootstrapControlInput struct {
	Catalog, Signature []byte
	Pin                r.CatalogPin
	Settings           []byte
	// Current must independently verify unrevoked signed approval of the exact
	// claim, a completed one-shot pre-audit, the installed schema identity,
	// a bootstrap-only role and an exclusive lease on the dedicated new
	// staging database. The caller must hold that lease through commit.
	Current func(context.Context, BootstrapControlClaim) bool
}

// BootstrapControl seeds a dedicated new staging PG17 database once. It is
// exclusively for offline administrator invocation and must never be exposed
// over HTTP. An unknown commit outcome requires reconciliation without retry.
func BootstrapControl(ctx context.Context, cfg Postgres, in BootstrapControlInput) (err error) {
	committing := false
	defer func() {
		if recover() != nil {
			err = ErrBootstrapFailed
			if committing {
				err = ErrBootstrapCommitUnknown
			}
		}
	}()
	if ctx == nil || ctx.Err() != nil {
		return ErrBootstrapFailed
	}
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()

	pin := in.Pin
	if cfg.Environment != "staging" || pin.Environment != cfg.Environment ||
		!validOriginHost(pin.OwnerHost) || !postgresIdentifier.MatchString(cfg.Role) ||
		!postgresIdentifier.MatchString(cfg.Database) || cfg.Current == nil || in.Current == nil ||
		len(in.Catalog) == 0 || len(in.Catalog) > 1<<20 ||
		len(in.Signature) != ed25519.SignatureSize || len(pin.Key) != ed25519.PublicKeySize ||
		len(in.Settings) == 0 || len(in.Settings) > 256<<10 || len(pin.ReleaseHosts) > 1<<20 {
		return ErrBootstrapFailed
	}
	remaining := 1 << 20
	for _, host := range pin.ReleaseHosts {
		if len(host) == 0 || len(host) > 253 || len(host) > remaining {
			return ErrBootstrapFailed
		}
		remaining -= len(host)
	}
	catalog := bytes.Clone(in.Catalog)
	signature := bytes.Clone(in.Signature)
	settings := bytes.Clone(in.Settings)
	pin.Key = bytes.Clone(pin.Key)
	pin.ReleaseHosts = append([]string(nil), pin.ReleaseHosts...)
	trust, err := r.LoadCatalog(pin, catalog, signature)
	if err != nil || trust == nil || ctx.Err() != nil {
		return ErrBootstrapFailed
	}
	catalogHash := sha256.Sum256(catalog)
	settingsHash := sha256.Sum256(settings)
	claim := BootstrapControlClaim{
		Environment:    cfg.Environment,
		Role:           cfg.Role,
		Database:       cfg.Database,
		OwnerHost:      pin.OwnerHost,
		CatalogSHA256:  hex.EncodeToString(catalogHash[:]),
		SettingsSHA256: hex.EncodeToString(settingsHash[:]),
		SchemaSHA256:   bootstrapSchemaSHA256,
	}
	current := func() bool {
		return ctx.Err() == nil && in.Current(ctx, claim) && ctx.Err() == nil &&
			cfg.Current(ctx, cfg.Environment, cfg.Role) && ctx.Err() == nil
	}
	if !current() {
		return ErrBootstrapFailed
	}
	db, err := OpenPostgres(ctx, cfg)
	if err != nil || db == nil {
		return ErrBootstrapFailed
	}
	defer db.Close()
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil || tx == nil {
		return ErrBootstrapFailed
	}
	defer tx.Rollback()
	if !freshControlDatabase(ctx, tx, cfg.Database, cfg.Role) || !current() {
		return ErrBootstrapFailed
	}
	service := admin.Service{
		DB:          db,
		Trust:       trust,
		Environment: cfg.Environment,
		Origin:      "https://" + pin.OwnerHost,
	}
	if service.SeedControl(ctx, tx, settings, claim.SettingsSHA256) != nil || !current() {
		return ErrBootstrapFailed
	}
	committing = true
	if tx.Commit() != nil {
		return ErrBootstrapCommitUnknown
	}
	return nil
}
