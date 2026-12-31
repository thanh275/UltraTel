package devices

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"

	"ultratel.local/chat/internal/access"
	"ultratel.local/chat/internal/identity"
)

// InspectRestart is strictly read-only. Do not reuse this snapshot for a
// mutation. Dispatch must take new primary locks through RegistryVault.Load.
func (v RegistryVault) InspectRestart(ctx context.Context, tx *sql.Tx, s access.Scope) (Registry, error) {
	var zero Registry
	if ctx == nil || ctx.Err() != nil || tx == nil || v.Open == nil || !s.Valid() || !registryRef.MatchString(v.Environment) || !registryRef.MatchString(s.Device) || !registryRef.MatchString(s.Account) {
		return zero, identity.Unavailable
	}
	const q = `SELECT p.revision,r.version,r.sealed FROM authority.principal p
 JOIN authority.registry r USING(environment,account_id,generation)
 JOIN d1.accounts a ON a.id=p.account_id AND a.generation=p.generation
 JOIN d1.control d ON d.singleton AND d.environment=p.environment
 WHERE p.environment=$1 AND p.account_id=$2 AND p.generation=$3 AND p.pin_epoch=$4
 AND d.revision BETWEEN 1 AND 9007199254740991 AND a.status='active' AND a.epoch>0
 AND NOT EXISTS(SELECT FROM authority.retired z WHERE z.environment=p.environment AND z.account_id=p.account_id AND z.generation=p.generation)
 AND current_setting('transaction_read_only')='on' AND current_setting('transaction_isolation')='serializable'`
	var revision, version uint64
	var sealed []byte
	if tx.QueryRowContext(ctx, q, v.Environment, s.Account, s.Generation, s.PinEpoch).Scan(&revision, &version, &sealed) != nil ||
		revision == 0 || version == 0 || len(sealed) == 0 || len(sealed) > 4194304 {
		return zero, identity.Denied
	}
	raw, err := v.Open(ctx, v.scope(s, version), sealed)
	defer clear(raw)
	var record registryRecord
	if err != nil || len(raw) > 2097152 || json.Unmarshal(raw, &record) != nil || record.Format != 1 || !validateRegistry(s, revision, record.Value) {
		return zero, identity.Denied
	}
	record.Value = canonicalRegistry(record.Value)
	check, err := json.Marshal(record)
	defer clear(check)
	if err != nil || !bytes.Equal(raw, check) || ctx.Err() != nil {
		return zero, identity.Denied
	}
	return record.Value, nil
}

// BootstrapRestart admits only a new generation after a durable retirement
// fence in this transaction. The normal enrollment path retains epoch one.
// A later remote lock creates a tombstone with no session or access grant.
func (v RegistryVault) BootstrapRestart(ctx context.Context, tx *sql.Tx, old access.Scope, next Registry, ticket Ticket) error {
	s := next.Scope(old.Device)
	rev, err := v.principal(ctx, tx, s)
	if err != nil || rev != 1 || !old.Valid() || old.Account == s.Account || s.Generation != old.Generation+1 ||
		s.PinEpoch != old.PinEpoch+1 || next.EraseSet || len(next.Machines) != 1 || !validateRegistry(s, rev, next) {
		return identity.Denied
	}
	m := next.Machines[s.Device]
	if m.ID != s.Device || m.Epoch != 1 || m.Revision != 1 || m.Attempts.Failures != 0 || !m.Attempts.Until.IsZero() {
		return identity.Denied
	}
	if ticket == (Ticket{}) {
		if m.Session != "" || m.Unlocked || !m.Revoked {
			return identity.Denied
		}
	} else if !next.Current(ticket) || !m.Unlocked || m.Remote || m.Revoked {
		return identity.Denied
	}
	var fenced bool
	const q = `SELECT EXISTS(SELECT FROM authority.retired z JOIN d1.accounts a ON a.id=z.account_id AND a.generation=z.generation
 WHERE z.environment=$1 AND z.account_id=$2 AND z.generation=$3 AND a.status='terminated' AND z.account_epoch=a.epoch)
 AND EXISTS(SELECT FROM d1.accounts WHERE id=$4 AND generation=$5 AND epoch=1 AND version=1 AND status='active')`
	if tx.QueryRowContext(ctx, q, v.Environment, old.Account, old.Generation, s.Account, s.Generation).Scan(&fenced) != nil || !fenced {
		return identity.Denied
	}
	raw, err := json.Marshal(registryRecord{1, canonicalRegistry(next)})
	defer clear(raw)
	if err != nil || len(raw) > 2097152 {
		return identity.Unavailable
	}
	sealed, err := v.Seal(ctx, v.scope(s, 1), raw)
	if err != nil || len(sealed) == 0 || len(sealed) > 4194304 || bytes.Equal(raw, sealed) {
		return identity.Unavailable
	}
	result, err := tx.ExecContext(ctx, `INSERT INTO authority.registry(environment,account_id,generation,version,sealed) VALUES($1,$2,$3,1,$4)`, v.Environment, s.Account, s.Generation, sealed)
	if err != nil || ctx.Err() != nil {
		return identity.Unavailable
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		return identity.Stale
	}
	return nil
}
