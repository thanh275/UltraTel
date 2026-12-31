package host

import (
	"bytes"
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"errors"
	"net/netip"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

// Postgres is supplied exclusively by the trusted supervisor. Client must
// issue a fresh short-lived certificate for each physical connection.
type Postgres struct {
	Environment, Role, Database, ServerName string
	Address                                netip.Addr
	Port                                   uint16
	CA                                     *x509.CertPool
	Client                                 func(context.Context) (tls.Certificate, error)
	Current                                func(context.Context, string, string) bool
}

var (
	errPostgres        = errors.New("postgres connection unavailable")
	postgresIdentifier = regexp.MustCompile(`^[a-z][a-z0-9_]{0,62}$`)
)

// OpenPostgres opens a verified pool. The server must REQUIRE certificate
// authentication for the exact role. The supervisor must close the pool on
// revocation because existing connections can be reused without a handshake.
func OpenPostgres(ctx context.Context, in Postgres) (*sql.DB, error) {
	if ctx == nil || ctx.Done() == nil || ctx.Err() != nil ||
		!originEnvironment.MatchString(in.Environment) ||
		!postgresIdentifier.MatchString(in.Role) || !postgresIdentifier.MatchString(in.Database) ||
		!validOriginHost(in.ServerName) || !in.Address.IsValid() || in.Address.Is4In6() ||
		in.Address.Zone() != "" || (!in.Address.IsPrivate() && !in.Address.IsLoopback()) ||
		in.Port == 0 || in.CA == nil || len(in.CA.Subjects()) == 0 ||
		in.Client == nil || in.Current == nil {
		return nil, errPostgres
	}
	for _, entry := range os.Environ() {
		if strings.HasPrefix(entry, "PG") {
			return nil, errPostgres
		}
	}
	current := func(ctx context.Context) bool {
		return ctx != nil && ctx.Err() == nil && in.Current(ctx, in.Environment, in.Role) && ctx.Err() == nil
	}
	if !current(ctx) {
		return nil, errPostgres
	}

	cfg, err := pgx.ParseConfig("host=localhost dbname=placeholder user=placeholder passfile=/dev/null sslcert='' sslkey='' sslrootcert='' sslmode=verify-full")
	if err != nil {
		return nil, errPostgres
	}
	cfg.Host = in.Address.String()
	cfg.Port = in.Port
	cfg.Database = in.Database
	cfg.User = in.Role
	cfg.Password = ""
	cfg.Fallbacks = nil
	cfg.ConnectTimeout = 5 * time.Second
	cfg.TLSConfig = &tls.Config{
		MinVersion: tls.VersionTLS13,
		ServerName: in.ServerName,
		RootCAs:    in.CA.Clone(),
	}
	cfg.RuntimeParams = map[string]string{
		"search_path":                         "pg_catalog",
		"timezone":                            "UTC",
		"statement_timeout":                   "15000",
		"lock_timeout":                        "5000",
		"idle_in_transaction_session_timeout": "30000",
	}

	db := stdlib.OpenDB(*cfg,
		stdlib.OptionBeforeConnect(func(ctx context.Context, conn *pgx.ConnConfig) error {
			if conn == nil || !current(ctx) {
				return errPostgres
			}
			cert, err := in.Client(ctx)
			if err != nil || !current(ctx) || len(cert.Certificate) == 0 || len(cert.Certificate[0]) == 0 || cert.PrivateKey == nil {
				return errPostgres
			}
			leaf, err := x509.ParseCertificate(cert.Certificate[0])
			now := time.Now().UTC()
			if err != nil || leaf == nil || leaf.IsCA || leaf.Subject.CommonName != in.Role ||
				now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
				return errPostgres
			}
			signer, ok := cert.PrivateKey.(crypto.Signer)
			if !ok {
				return errPostgres
			}
			if !postgresSignerMatches(signer, leaf) || !current(ctx) {
				return errPostgres
			}
			cert.Leaf = leaf
			conn.TLSConfig = cfg.TLSConfig.Clone()
			if !current(ctx) {
				return errPostgres
			}
			now = time.Now().UTC()
			if now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
				return errPostgres
			}
			conn.TLSConfig.Certificates = []tls.Certificate{cert}
			return nil
		}),
		stdlib.OptionAfterConnect(func(ctx context.Context, conn *pgx.Conn) error {
			if conn == nil || !current(ctx) {
				return errPostgres
			}
			var allowed bool
			err := conn.QueryRow(ctx, `SELECT current_database() = $1
				AND current_user = $2 AND session_user = $2
				AND r.rolcanlogin AND NOT r.rolsuper AND NOT r.rolbypassrls AND NOT r.rolcreatedb
				AND NOT r.rolcreaterole AND NOT r.rolreplication
				AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_auth_members m WHERE m.member = r.oid)
				AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_database d WHERE d.datdba = r.oid)
				AND NOT pg_catalog.has_database_privilege(r.oid, current_database(), 'CREATE')
				AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_namespace n
					WHERE n.nspname !~ '^pg_' AND n.nspname <> 'information_schema'
					AND pg_catalog.has_schema_privilege(r.oid, n.oid, 'CREATE'))
				FROM pg_catalog.pg_roles r WHERE r.rolname = current_user`, in.Database, in.Role).Scan(&allowed)
			if err != nil || !allowed || !current(ctx) {
				return errPostgres
			}
			return nil
		}),
	)
	db.SetMaxOpenConns(8)
	db.SetMaxIdleConns(2)
	db.SetConnMaxIdleTime(2 * time.Minute)
	db.SetConnMaxLifetime(10 * time.Minute)
	pingCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := db.PingContext(pingCtx); err != nil || !current(pingCtx) {
		_ = db.Close()
		return nil, errPostgres
	}
	return db, nil
}

func postgresSignerMatches(signer crypto.Signer, leaf *x509.Certificate) (matched bool) {
	defer func() {
		if recover() != nil {
			matched = false
		}
	}()
	key, err := x509.MarshalPKIXPublicKey(signer.Public())
	return err == nil && len(key) != 0 && bytes.Equal(key, leaf.RawSubjectPublicKeyInfo)
}
