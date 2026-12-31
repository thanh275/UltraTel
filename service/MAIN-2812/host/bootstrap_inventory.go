package host

import (
	"context"
	"database/sql"
	"strings"
)

const freshControlTables = `
d1.control d1.accounts d1.groups d1.applications d1.metrics d1.previews
d1.audit d1.outbox d1.backups d1.invite_grants
authority.principal authority.device authority.official authority.lease authority.retired
m2.operations m2.streams m2.changes m2.cursors m2.message_rows
m2.contact_subscriptions m2.drafts m2.quota_books m2.quota_holds m2.quota_charges
m2.object_leases m2.object_refs m2.object_viewer_denials m2.object_grants
m2.reference_leases m2.alert_targets m2.alert_handoffs m2.push_delivery
m4.writer m4.operations n1.inbox n1.final_notice otp.challenge otp.proof otp.suppressed
`

// freshControlDatabase checks the caller-owned serializable transaction.
// The caller must separately ensure exclusive access throughout bootstrap
// and abort the transaction on failure. The advisory lock is cooperative.
func freshControlDatabase(ctx context.Context, tx *sql.Tx, database, role string) bool {
	if ctx == nil || ctx.Done() == nil || ctx.Err() != nil || tx == nil ||
		!postgresIdentifier.MatchString(database) || !postgresIdentifier.MatchString(role) {
		return false
	}
	if _, err := tx.ExecContext(ctx, `SET LOCAL search_path = pg_catalog`); err != nil {
		return false
	}
	check := func(query string, args ...any) bool {
		var ok bool
		return tx.QueryRowContext(ctx, query, args...).Scan(&ok) == nil && ok && ctx.Err() == nil
	}
	if !check(`SELECT current_database()::text = $1 AND session_user::text = $2
		AND current_user::text = $2 AND current_setting('transaction_isolation') = 'serializable'
		AND current_setting('server_version_num')::integer BETWEEN 170000 AND 179999
		AND NOT pg_is_in_recovery()`, database, role) ||
		!check(`SELECT pg_try_advisory_xact_lock(4850181449253011457::bigint)`) ||
		!check(`SELECT NOT EXISTS (
			SELECT 1 FROM pg_catalog.pg_namespace
			WHERE nspname !~ '^pg_' AND nspname NOT IN
			('information_schema', 'public', 'd1', 'authority', 'm2', 'm4', 'n1', 'otp')
		)`) {
		return false
	}

	tables := strings.Fields(freshControlTables)
	expected := make(map[[2]string]bool, len(tables))
	for _, table := range tables {
		schema, name, _ := strings.Cut(table, ".")
		expected[[2]string{schema, name}] = true
	}
	if len(expected) != 40 {
		return false
	}
	rows, err := tx.QueryContext(ctx, `SELECT n.nspname, c.relname,
		c.relkind = 'r' AND c.relpersistence = 'p' AND NOT c.relispartition
		AND NOT c.relrowsecurity AND NOT c.relforcerowsecurity
		AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_inherits i
			WHERE i.inhrelid = c.oid OR i.inhparent = c.oid)
		FROM pg_catalog.pg_class c
		JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
		WHERE n.nspname !~ '^pg_' AND n.nspname <> 'information_schema'
		AND c.relkind IN ('r', 'v', 'm', 'f', 'p')`)
	if err != nil {
		return false
	}
	defer rows.Close()
	for rows.Next() {
		var key [2]string
		var valid bool
		if rows.Scan(&key[0], &key[1], &valid) != nil || !valid || !expected[key] {
			return false
		}
		delete(expected, key)
	}
	if rows.Close() != nil || rows.Err() != nil || len(expected) != 0 || ctx.Err() != nil {
		return false
	}

	for _, table := range tables {
		if table == "m4.writer" {
			if !check(`SELECT count(*) = 1 AND count(*) FILTER (
				WHERE singleton IS TRUE AND revision = 0 AND sequence = 0
			) = 1 FROM m4.writer`) {
				return false
			}
		} else if !check(`SELECT NOT EXISTS (SELECT 1 FROM ` + table + `)`) {
			return false
		}
	}
	return ctx.Err() == nil
}
