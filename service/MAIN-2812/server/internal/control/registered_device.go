package control

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"time"
	"unicode/utf8"

	"ultratel.local/chat/internal/devices"
	"ultratel.local/chat/internal/identity"
)

// Check the actual mappings before deferring by name. SET CONSTRAINTS
// affects every same-named constraint in the schema. A renamed, duplicated,
// disabled or redirected reference must fail before either protected insert.
func deferRegistrationPrincipal(ctx context.Context, tx *sql.Tx, env string, p RegistrationPlan) error {
	// The writer already owns the D1 lock and this newly inserted account.
	// Referencing both children here holds their relation locks through commit.
	const fresh = `SELECT a.generation=1 AND a.epoch=1 AND a.version=1 AND a.status='active' AND a.devices=1
 AND a.label=$3 AND a.username=$4 AND a.phone_index<>'' AND a.registered<=a.last_seen AND a.last_seen<=clock_timestamp()
 AND NOT EXISTS(SELECT FROM authority.principal WHERE environment=$1 AND account_id=a.id)
 AND NOT EXISTS(SELECT FROM authority.registry WHERE environment=$1 AND account_id=a.id)
 AND NOT EXISTS(SELECT FROM authority.known_installation WHERE environment=$1 AND account_id=a.id)
 AND NOT EXISTS(SELECT FROM authority.retired WHERE environment=$1 AND account_id=a.id)
 FROM d1.accounts a WHERE a.id=$2 FOR SHARE OF a`
	var ok bool
	if tx.QueryRowContext(ctx, fresh, env, p.Intent.New.ID, p.Intent.Profile.DisplayName, p.Intent.Profile.Username).Scan(&ok) != nil || !ok {
		return identity.Stale
	}
	const check = `WITH expected(child, fk) AS (VALUES
 ('authority.registry'::regclass,'registry_environment_account_id_generation_fkey'::name),
 ('authority.known_installation'::regclass,'known_installation_environment_account_id_generation_fkey'::name))
 SELECT current_setting('session_replication_role')='origin' AND current_setting('transaction_isolation')='serializable'
 AND count(*)=2 AND bool_and(f.oid IS NOT NULL AND f.conrelid=e.child AND f.contype='f'
 AND f.confrelid='authority.principal'::regclass AND f.convalidated AND f.condeferrable AND NOT f.condeferred
 AND f.confupdtype='a' AND f.confdeltype='a' AND f.confmatchtype='s'
 AND cardinality(f.conkey)=3 AND cardinality(f.confkey)=3
 AND EXISTS(SELECT FROM pg_catalog.pg_constraint pk WHERE pk.conrelid=f.confrelid
  AND pk.contype='p' AND pk.conkey=f.confkey AND pk.convalidated)
 AND (SELECT count(*)=3 FROM unnest(f.conkey,f.confkey) WITH ORDINALITY AS pair(src,dst,pos)
  JOIN pg_catalog.pg_attribute a ON a.attrelid=f.conrelid AND a.attnum=pair.src
  JOIN pg_catalog.pg_attribute b ON b.attrelid=f.confrelid AND b.attnum=pair.dst
  WHERE a.attname=b.attname AND a.attname=(ARRAY['environment','account_id','generation']::name[])[pair.pos::int]
  AND a.atttypid=b.atttypid AND a.atttypid=CASE WHEN pair.pos=3 THEN 'bigint'::regtype ELSE 'text'::regtype END
  AND a.attnotnull AND b.attnotnull AND NOT a.attisdropped AND NOT b.attisdropped)
 AND EXISTS(SELECT FROM pg_catalog.pg_trigger t WHERE t.tgconstraint=f.oid AND t.tgrelid=f.conrelid
  AND t.tgisinternal AND t.tgtype=5 AND t.tgenabled IN ('O','A') AND t.tgdeferrable AND NOT t.tginitdeferred))
 FROM expected e LEFT JOIN pg_catalog.pg_constraint f
 ON f.connamespace='authority'::regnamespace AND f.conname=e.fk`
	if tx.QueryRowContext(ctx, check).Scan(&ok) != nil || !ok || ctx.Err() != nil {
		return identity.Unavailable
	}
	if _, err := tx.ExecContext(ctx, `SET CONSTRAINTS authority.registry_environment_account_id_generation_fkey,
 authority.known_installation_environment_account_id_generation_fkey DEFERRED`); err != nil || ctx.Err() != nil {
		return identity.Unavailable
	}
	return nil
}

// StageRegisteredDevice runs before EnrollmentWriter.projectFirst. Contacts
// must still see no principal here. Only the two principal references are
// deferred, and both must be satisfied by the same transaction. RegistryVault
// Save requires the principal already to exist, so use its exact v1 framing
// for this single, freshly computed device and verify the sealed row in place.
func StageRegisteredDevice(ctx context.Context, tx *sql.Tx, v devices.RegistryVault, w identity.EntryWitness, p RegistrationPlan) error {
	if missingPINValue(ctx) || ctx.Err() != nil || tx == nil || v.Environment != w.Environment || v.Open == nil || v.Seal == nil ||
		!w.RegistrationExecution() || p.Pending || p.Flow.Step() != identity.Done {
		return identity.Denied
	}
	phase, err := w.Lock(ctx, tx)
	if err != nil || phase != identity.EntryExternal {
		return identity.Denied
	}
	r, t := p.Registry.Copy(), p.First
	o, s := r.Owner, t.Scope
	m := r.Machines[w.Device]
	now := time.Now().UTC()
	if !r.Authorize(t, now) || !r.EraseSet || len(r.Machines) != 1 || t.Epoch != 1 || s.Device != w.Device ||
		o != p.Intent.New || o.ID != p.Intent.Profile.NewID || o.Generation != 1 || o.PinEpoch != 1 || o.Revision != 1 ||
		!pinReference.MatchString(o.ID) || !pinReference.MatchString(o.PhoneRef) || !pinReference.MatchString(o.MailRef) ||
		!pinReference.MatchString(p.Intent.FlowID) || o.ID == p.Expected.ID || p.Intent.Supersedes != p.Expected.ID ||
		p.Intent.RevokeOld != (p.Expected.ID != "") || m.ID != s.Device || m.Epoch != 1 || m.Revision != 1 ||
		m.Remote || m.Revoked || !m.Unlocked || m.Session != t.Session || s != r.Scope(w.Device) ||
		!m.Attempts.For(s) || m.Attempts.Failures != 0 || !m.Attempts.Until.IsZero() ||
		!m.Info.Platform.Mobile() || !p.Flow.MatchesDevice(s.Device, m.Info.Platform) ||
		m.Info.LoginAt.IsZero() || m.Info.LoginAt.After(now) || !m.Info.LoginAt.Before(w.ValidUntil) ||
		!m.Info.LastSeen.Equal(m.Info.LoginAt) {
		return identity.Denied
	}
	for _, x := range []string{m.Session, m.Info.Name, m.Info.Build, m.Info.OS, m.Info.IP, m.Info.Region} {
		if !utf8.ValidString(x) {
			return identity.Denied
		}
	}
	m.Info.LoginAt, m.Info.LastSeen = m.Info.LoginAt.UTC(), m.Info.LastSeen.UTC()
	m.Attempts.Until = m.Attempts.Until.UTC()
	r.Machines[m.ID] = m
	aad, err := json.Marshal([]any{"authority.registry.v1", v.Environment, s.Account, s.Generation, uint64(1)})
	if err != nil {
		return identity.Unavailable
	}
	raw, err := json.Marshal(struct {
		Format int
		Value  devices.Registry
	}{1, r})
	defer clear(raw)
	if err != nil || len(raw) > 2097152 {
		return identity.Unavailable
	}
	input := bytes.Clone(raw)
	defer clear(input)
	sealed, err := v.Seal(ctx, bytes.Clone(aad), input)
	defer clear(sealed)
	if err != nil || len(sealed) == 0 || len(sealed) > 4194304 || bytes.Equal(raw, sealed) || ctx.Err() != nil {
		return identity.Unavailable
	}
	if err := deferRegistrationPrincipal(ctx, tx, v.Environment, p); err != nil {
		return err
	}
	const save = `INSERT INTO authority.registry(environment,account_id,generation,version,sealed)
 VALUES ($1,$2,1,1,$3) RETURNING sealed`
	var stored []byte
	if tx.QueryRowContext(ctx, save, v.Environment, s.Account, sealed).Scan(&stored) != nil || !bytes.Equal(stored, sealed) {
		return identity.Stale
	}
	got, err := v.Open(ctx, aad, stored)
	defer clear(got)
	if err != nil || !bytes.Equal(got, raw) || ctx.Err() != nil {
		return identity.Stale
	}
	const known = `INSERT INTO authority.known_installation(environment,account_id,generation,installation,device_id)
 VALUES($1,$2,1,$3,$4) RETURNING installation,device_id`
	var installation, device string
	if tx.QueryRowContext(ctx, known, v.Environment, s.Account, w.Installation, s.Device).Scan(&installation, &device) != nil ||
		installation != w.Installation || device != s.Device || ctx.Err() != nil {
		return identity.Stale
	}
	if phase, err := w.Lock(ctx, tx); err != nil || phase != identity.EntryExternal || ctx.Err() != nil {
		return identity.Denied
	}
	return nil
}
