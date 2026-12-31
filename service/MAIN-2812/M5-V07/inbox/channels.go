package inbox

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"io/fs"
	"time"
	c "ultratel.local/chat/internal/chatcore"
	r "ultratel.local/chat/m5runtime"
)

// Reject a shared owner/public role, including column-only grants. This is a
// necessary preflight, not deployment approval. Roles, procedures, RLS and
// independent audit still need review by the provisioner on the target DB.
func preflight(ctx context.Context, channel r.Channel, private bool) error {
	s := channel.Service
	if ctx.Err() != nil || s.DB == nil || r.CheckDB(ctx, s, private) != nil {
		return c.Unavailable
	}
	sub, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	tx, err := s.DB.BeginTx(sub, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return c.Unavailable
	}
	defer tx.Rollback()
	const guard = `SELECT current_user=session_user AND count(*)=2 AND bool_and(
 NOT has_schema_privilege(current_user,n.oid,'CREATE') AND NOT pg_has_role(current_user,n.nspowner,'MEMBER')
 AND has_schema_privilege(current_user,n.oid,'USAGE')=($1::boolean AND n.nspname='authority'))
 FROM pg_catalog.pg_namespace n WHERE n.nspname IN ('authority','n1')`
	var ok bool
	if tx.QueryRowContext(sub, guard, private).Scan(&ok) != nil || !ok {
		return c.Denied
	}
	const tables = `SELECT count(*) FILTER (WHERE n.nspname='authority' AND c.relkind='r' AND c.relname IN
 ('device','principal','lease','official','retired'))=5 AND
 count(*) FILTER (WHERE n.nspname='n1' AND c.relkind='r' AND c.relname IN ('inbox','final_notice'))=2 AND
 bool_and(NOT pg_has_role(current_user,c.relowner,'MEMBER') AND NOT has_table_privilege(current_user,c.oid,'DELETE,TRUNCATE,TRIGGER')
 AND NOT has_any_column_privilege(current_user,c.oid,'REFERENCES') AND
 CASE WHEN $1::boolean AND n.nspname='authority' THEN
 (c.relname IN ('device','principal','lease','official','retired')
 AND has_any_column_privilege(current_user,c.oid,'INSERT')=(c.relname='retired')
 AND has_any_column_privilege(current_user,c.oid,'UPDATE')=(c.relname<>'retired')
 AND has_any_column_privilege(current_user,c.oid,'SELECT') AND NOT has_table_privilege(current_user,c.oid,'UPDATE'))
 ELSE NOT has_any_column_privilege(current_user,c.oid,'SELECT,INSERT,UPDATE') END)
 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON c.relnamespace=n.oid
 WHERE n.nspname IN ('authority','n1') AND c.relkind IN ('r','p','v','m','f')`
	if tx.QueryRowContext(sub, tables, private).Scan(&ok) != nil || !ok {
		return c.Denied
	}
	if private {
		// Principal revision is the sole lock column. Other writes are limited to
		// cutting current grants, not editing the subject or the epoch at issue.
		const fields = `SELECT bool_and(has_column_privilege(current_user,c.oid,a.attnum,'UPDATE')=
 ((c.relname='device' AND a.attname IN ('revoked','unlocked','session_digest','device_epoch','revision'))
 OR (c.relname='principal' AND a.attname='revision') OR (c.relname='lease' AND a.attname='revoked_at')
 OR (c.relname='official' AND a.attname IN ('active','revision'))))
 FROM pg_catalog.pg_attribute a JOIN pg_catalog.pg_class c ON a.attrelid=c.oid
 JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='authority'
 AND c.relkind='r' AND a.attnum>0 AND NOT a.attisdropped`
		if tx.QueryRowContext(sub, fields).Scan(&ok) != nil || !ok {
			return c.Denied
		}
	}
	if sub.Err() != nil || tx.Commit() != nil {
		return c.Unavailable
	}
	return nil
}

// Separate process contracts. No startup flags, default addresses, public
// fallback, password fields or credential discovery. The private process is
// never constructed by the app that serves the public policy.
type OwnerHost struct {
	DB                                 *sql.DB
	OwnerOrigin, PolicyOrigin, Address string
	Catalog                            *r.CatalogTrust
	Principal                          r.Principal
	Presence                           r.Presence
	Directory                          r.PhoneDirectory
	Certificate                        tls.Certificate
	MacCA                              *x509.CertPool
	Assets                             fs.FS
}

func (h OwnerHost) Serve(ctx context.Context) error {
	if ctx.Err() != nil || h.Catalog == nil || h.Presence == nil || h.Directory == nil || h.MacCA == nil || h.Assets == nil {
		return c.Denied
	}
	auth, err := r.NewOwnerAuth(h.Principal, h.Presence)
	if err != nil {
		return c.Denied
	}
	defer auth.Invalidate()
	fences, err := DatabaseFences(h.Principal.Environment)
	if err != nil {
		return c.Denied
	}
	channel, err := r.OwnerChannel(h.DB, h.OwnerOrigin, h.PolicyOrigin, h.Catalog, auth, h.Directory, fences)
	if err != nil || preflight(ctx, channel, true) != nil {
		return c.Unavailable
	}
	return channel.ServeOwner(ctx, h.Address, h.Certificate, h.MacCA, h.Assets)
}

type PolicyHost struct {
	ReadOnly                           *sql.DB
	OwnerOrigin, PolicyOrigin, Address string
	Catalog                            *r.CatalogTrust
	Certificate                        tls.Certificate
}

func (h PolicyHost) Serve(ctx context.Context) error {
	if ctx.Err() != nil || h.Catalog == nil {
		return c.Unavailable
	}
	channel, err := r.PolicyChannel(h.ReadOnly, h.OwnerOrigin, h.PolicyOrigin, h.Catalog)
	if err != nil || preflight(ctx, channel, false) != nil {
		return c.Unavailable
	}
	return channel.ServePolicy(ctx, h.Address, h.Certificate)
}
