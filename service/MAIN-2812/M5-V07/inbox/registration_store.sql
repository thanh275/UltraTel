-- Offline only. The migration runner must use one transaction for preflight
-- and this entire file, aborting on any mismatch. Never use autocommit.
-- Install d1, authority, entry_admission, EntryClaimDDL, entry_authority,
-- FlowVaultDDL, RegistryVaultDDL, PINAuthorityDDL and directory_vault first.
-- Before either ALTER, hold ACCESS EXCLUSIVE on authority.principal,
-- authority.registry and authority.known_installation through commit.
-- Verify both names below in pg_constraint, each unique within authority,
-- validated, NOT DEFERRABLE, MATCH SIMPLE, NO ACTION on update and delete.
-- Resolve conkey and confkey through pg_attribute in ordinal order. Require
-- exactly (environment text, account_id text, generation bigint) NOT NULL
-- on each named child referencing the same authority.principal primary key.
-- Do not guess a renamed constraint. Both remain immediate by default.
-- Run with offline DDL rights only. The runtime writer needs SELECT/INSERT
-- on registration_receipt, read access to the projections below and EXECUTE
-- on lock_entry_key and lock_entry_nonce. Keep ownership and DDL separate.
ALTER TABLE authority.registry
 ALTER CONSTRAINT registry_environment_account_id_generation_fkey
 DEFERRABLE INITIALLY IMMEDIATE;
ALTER TABLE authority.known_installation
 ALTER CONSTRAINT known_installation_environment_account_id_generation_fkey
 DEFERRABLE INITIALLY IMMEDIATE;

-- A locked owner still owns both selectors. Resolve existing duplicates
-- before installation. Never repair a conflicting account by upserting it.
CREATE UNIQUE INDEX registration_live_phone ON d1.accounts(phone_index)
 WHERE status<>'terminated';
CREATE UNIQUE INDEX registration_live_username ON d1.accounts(lower(username COLLATE "C"))
 WHERE status<>'terminated';

CREATE TABLE authority.registration_receipt (
 environment text NOT NULL CHECK(environment='staging'),
 claim_id text NOT NULL CHECK(claim_id ~ '^[A-Za-z0-9_-]{1,96}$'),
 operation text NOT NULL CHECK(operation ~ '^[A-Za-z0-9_-]{1,96}$' AND operation<>claim_id),
 authorization_id text NOT NULL CHECK(authorization_id ~ '^[A-Za-z0-9_-]{1,96}$'),
 flow_id text NOT NULL CHECK(flow_id ~ '^[A-Za-z0-9_-]{1,96}$'),
 before_version bigint NOT NULL CHECK(before_version BETWEEN 1 AND 9007199254740990),
 after_version bigint NOT NULL CHECK(after_version BETWEEN 1 AND 9007199254740991),
 pending boolean NOT NULL,
 created timestamptz NOT NULL DEFAULT clock_timestamp() CHECK(isfinite(created)),
 deadline timestamptz NOT NULL CHECK(isfinite(deadline) AND deadline>created),
 account_id text, session_digest bytea, session_until timestamptz, room_id text,
 sealed bytea NOT NULL CHECK(octet_length(sealed) BETWEEN 1 AND 131072),
 PRIMARY KEY(environment,claim_id), UNIQUE(environment,operation),
 UNIQUE(environment,authorization_id),
 FOREIGN KEY(environment,authorization_id) REFERENCES authority.entry_nonce(environment,authorization_id),
 FOREIGN KEY(environment,flow_id) REFERENCES authority.entry_flow(environment,flow_id),
 CHECK(after_version=before_version+1 OR (pending AND after_version=before_version)),
 CHECK((pending AND account_id IS NULL AND session_digest IS NULL AND session_until IS NULL AND room_id IS NULL)
 OR (NOT pending AND account_id IS NOT NULL AND account_id ~ '^[A-Za-z0-9_-]{1,96}$'
 AND session_digest IS NOT NULL AND octet_length(session_digest)=32
 AND session_until IS NOT NULL AND isfinite(session_until) AND session_until>created
 AND room_id IS NOT NULL AND room_id ~ '^[A-Za-z0-9_-]{1,96}$'))
);
CREATE UNIQUE INDEX registration_one_transition ON authority.registration_receipt(environment,flow_id,before_version)
 WHERE after_version>before_version;
CREATE UNIQUE INDEX registration_no_recycled_session ON authority.registration_receipt(environment,session_digest)
 WHERE NOT pending;
CREATE TRIGGER registration_no_edit BEFORE UPDATE OR DELETE OR TRUNCATE
 ON authority.registration_receipt FOR EACH STATEMENT EXECUTE FUNCTION d1.no_edit();
REVOKE ALL ON TABLE authority.registration_receipt FROM PUBLIC;

-- Check the end of the entire unit including contact work, projection and
-- quota. Execute with the writer's existing rights, without role switching.
CREATE FUNCTION authority.check_registration_commit() RETURNS trigger
 LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $$
DECLARE
 n record;
 final_at timestamptz;
BEGIN
 SELECT x.* INTO STRICT n FROM authority.lock_entry_nonce(NEW.environment,NEW.authorization_id,NULL) x
 JOIN LATERAL authority.lock_entry_key(x.environment,x.key_id) h
 ON h.environment=x.environment AND h.key_id=x.key_id AND h.device=x.device
 AND h.installation=x.installation AND h.certificate_hash=x.certificate_hash
 AND h.revoked_at IS NULL AND h.not_before<=x.consumed_at AND h.not_after>=x.valid_until
 JOIN d1.control p ON p.singleton AND p.environment=x.environment AND p.revision=x.policy_revision
 JOIN authority.entry_flow f ON f.environment=x.environment AND f.flow_id=NEW.flow_id
 WHERE x.environment=NEW.environment AND x.authorization_id=NEW.authorization_id
 AND x.mode='execute' AND x.action='register' AND x.operation=NEW.operation
 AND x.claim_id=NEW.claim_id AND x.revoked_at IS NULL AND x.valid_until>=NEW.deadline
 AND isfinite(x.consumed_at) AND x.consumed_at<=NEW.created
 AND f.version=NEW.after_version AND f.terminal=(NOT NEW.pending);
 IF NEW.pending THEN
  IF NOT EXISTS(SELECT FROM d1.applications a WHERE a.id=NEW.flow_id AND a.status='pending'
    AND isfinite(a.created) AND a.created<=NEW.created) THEN
   RAISE EXCEPTION 'registration application unavailable';
  END IF;
 ELSE
  IF NOT EXISTS(
   SELECT FROM d1.accounts a
   JOIN authority.principal p ON p.environment=NEW.environment AND p.account_id=a.id AND p.generation=a.generation
   JOIN authority.device d ON (d.environment,d.account_id,d.generation)=(p.environment,p.account_id,p.generation)
   JOIN authority.registry r ON (r.environment,r.account_id,r.generation)=(p.environment,p.account_id,p.generation)
   JOIN authority.known_installation k ON (k.environment,k.account_id,k.generation,k.device_id)=(p.environment,p.account_id,p.generation,d.device_id)
   JOIN authority.person v ON (v.environment,v.account_id,v.generation)=(p.environment,p.account_id,p.generation)
   JOIN authority.official s ON (s.environment,s.account_id,s.generation)=(p.environment,p.account_id,p.generation)
   WHERE a.id=NEW.account_id AND a.status='active' AND a.generation=1 AND a.version=1 AND a.epoch=1 AND a.devices=1
   AND n.consumed_at<=a.registered AND a.registered<=a.last_seen AND a.last_seen<=NEW.created
   AND p.pin_epoch=1 AND p.revision=1 AND r.version=1 AND v.revision=1
   AND d.device_id=n.device AND k.installation=n.installation AND d.platform IN ('IP','AN','TA','PA')
   AND d.valid_until=NEW.session_until AND d.session_digest=NEW.session_digest AND d.unlocked AND NOT d.revoked
   AND NOT d.remote_locked AND d.failures=0 AND d.blocked_until IS NULL
   AND d.issued_epoch=1 AND d.device_epoch=1 AND d.pin_epoch=1 AND d.revision=1
   AND s.room_id=NEW.room_id AND s.active AND s.revision=1
   AND s.history_floor=0 AND s.cleared=0 AND s.cutover=0
   AND NOT EXISTS(SELECT FROM authority.principal other WHERE other.environment=p.environment
    AND other.account_id=a.id AND other.generation<>1)
   AND NOT EXISTS(SELECT FROM authority.device other WHERE other.environment=p.environment
    AND other.account_id=a.id AND other.device_id<>n.device)
   AND NOT EXISTS(SELECT FROM authority.known_installation other WHERE other.environment=p.environment
    AND other.account_id=a.id AND other.installation<>n.installation)
   AND NOT EXISTS(SELECT FROM authority.retired z WHERE z.environment=NEW.environment AND z.account_id=a.id)
  ) THEN RAISE EXCEPTION 'registration projection unavailable'; END IF;
 END IF;
 final_at := clock_timestamp();
 IF current_setting('transaction_isolation')<>'serializable' OR current_setting('session_replication_role')<>'origin'
 OR NOT isfinite(final_at) OR final_at<NEW.created OR final_at>=NEW.deadline
 OR (NOT NEW.pending AND final_at>=NEW.session_until) THEN
  RAISE EXCEPTION 'registration window closed';
 END IF;
 RETURN NULL;
END;
$$;
REVOKE ALL ON FUNCTION authority.check_registration_commit() FROM PUBLIC;
CREATE CONSTRAINT TRIGGER registration_commit
 AFTER INSERT ON authority.registration_receipt DEFERRABLE INITIALLY DEFERRED
 FOR EACH ROW EXECUTE FUNCTION authority.check_registration_commit();
