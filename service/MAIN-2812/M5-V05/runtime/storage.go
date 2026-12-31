package m5runtime

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"time"
	"ultratel.local/chat/internal/admin"
)

// The provisioner supplies a PostgreSQL connector with its environment-specific
// verified transport and restricted identity. No DSN or password in this module.
func OpenStore(ctx context.Context, connector driver.Connector, environment string, owner bool) (*sql.DB, error) {
	if connector == nil || !label.MatchString(environment) {
		return nil, unavailable
	}
	db := sql.OpenDB(connector)
	db.SetConnMaxLifetime(15 * time.Minute)
	db.SetConnMaxIdleTime(time.Minute)
	db.SetMaxIdleConns(2)
	db.SetMaxOpenConns(8)
	if CheckDB(ctx, admin.Service{DB: db, Environment: environment}, owner) != nil {
		_ = db.Close()
		return nil, unavailable
	}
	return db, nil
}

// This preflight rejects obvious provisioning mistakes. Role memberships,
// external audit, migrations, RLS and independent grants still need deployment review.
func CheckDB(parent context.Context, s admin.Service, owner bool) error {
	if s.DB == nil || !label.MatchString(s.Environment) {
		return unavailable
	}
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	tx, e := s.DB.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if e != nil {
		return unavailable
	}
	defer tx.Rollback()
	var ok bool
	const guard = `SELECT count(*)=1 AND coalesce(bool_and(environment=$1 AND revision>0),false)
 AND NOT has_schema_privilege(current_user,'d1','CREATE')
 AND NOT EXISTS(SELECT FROM pg_catalog.pg_roles WHERE rolname=current_user AND (rolsuper OR rolcreaterole OR rolbypassrls))
 AND NOT EXISTS(SELECT FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
 WHERE n.nspname='d1' AND c.relkind in ('r','p') AND (pg_has_role(current_user,c.relowner,'USAGE') OR has_table_privilege(current_user,c.oid,'TRUNCATE')))
 FROM d1.control WHERE singleton`
	if tx.QueryRowContext(ctx, guard, s.Environment).Scan(&ok) != nil || !ok {
		return unavailable
	}
	if owner {
		const q = `SELECT has_table_privilege(current_user,'d1.audit','INSERT')
 AND NOT has_table_privilege(current_user,'d1.audit','UPDATE,DELETE,TRIGGER')
 AND NOT has_any_column_privilege(current_user,'d1.audit','UPDATE')
 AND has_table_privilege(current_user,'d1.control','UPDATE')
 AND has_table_privilege(current_user,'d1.outbox','SELECT')
 AND has_table_privilege(current_user,'d1.outbox','UPDATE')
 AND EXISTS(SELECT FROM pg_catalog.pg_trigger WHERE tgrelid='d1.audit'::regclass AND tgname='append_only' AND tgenabled IN ('O','A'))`
		if tx.QueryRowContext(ctx, q).Scan(&ok) != nil || !ok {
			return unavailable
		}
	} else {
		const q = `SELECT NOT EXISTS(SELECT FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
 WHERE n.nspname='d1' AND c.relkind in ('r','p','v','m','f') AND
 (has_table_privilege(current_user,c.oid,'INSERT,UPDATE,DELETE,TRIGGER,TRUNCATE') OR has_any_column_privilege(current_user,c.oid,'INSERT,UPDATE') OR
 (c.relname<>'control' AND has_any_column_privilege(current_user,c.oid,'SELECT'))))`
		if tx.QueryRowContext(ctx, q).Scan(&ok) != nil || !ok {
			return unavailable
		}
	}
	if tx.Commit() != nil {
		return unavailable
	}
	return nil
}

// Only metadata whose meaning is exact in D1. New-today requires the owner's
// chosen reporting location; online/RTC/storage must not be inferred from last_seen.
type Metadata struct {
	DB          *sql.DB
	Environment string
	Location    *time.Location
}

var _ admin.Measurements = Metadata{}

func (m Metadata) Read(ctx context.Context, env, name string) (time.Time, *int64, string, error) {
	fail := func() (time.Time, *int64, string, error) { return time.Time{}, nil, "", unavailable }
	if m.DB == nil || m.Environment != env || !label.MatchString(env) {
		return fail()
	}
	var at time.Time
	var n int64
	tx, e := m.DB.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if e != nil {
		return fail()
	}
	defer tx.Rollback()
	if tx.QueryRowContext(ctx, `SELECT transaction_timestamp() FROM d1.control WHERE singleton AND environment=$1`, env).Scan(&at) != nil {
		return fail()
	}
	var row *sql.Row
	switch name {
	case "accounts":
		row = tx.QueryRowContext(ctx, `SELECT count(*) FROM d1.accounts WHERE status IN ('active','locked')`)
	case "groups":
		row = tx.QueryRowContext(ctx, `SELECT count(*) FROM d1.groups WHERE status IN ('active','locked')`)
	case "newToday":
		if m.Location == nil {
			return fail()
		}
		local := at.In(m.Location)
		start := time.Date(local.Year(), local.Month(), local.Day(), 0, 0, 0, 0, m.Location)
		row = tx.QueryRowContext(ctx, `SELECT count(*) FROM d1.accounts WHERE registered >= $1 AND registered <= $2`, start, at)
	default:
		return fail()
	}
	if row.Scan(&n) != nil || n < 0 || tx.Commit() != nil {
		return fail()
	}
	return at, &n, "", nil
}
