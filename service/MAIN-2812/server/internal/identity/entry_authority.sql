-- Install after host/entry_admission.sql and EntryClaimDDL. This is the
-- consumed proof ledger, not an identity, session or mutation outcome.
-- Only the admission role can INSERT. Never delete, truncate, grant UPDATE,
-- or reset a consumed nonce after cancellation, failed Run or lost response.
CREATE TABLE authority.entry_nonce (
 environment text NOT NULL CHECK(environment='staging'),
 key_id bytea NOT NULL CHECK(octet_length(key_id)=32),
 nonce bytea NOT NULL CHECK(octet_length(nonce)=32),
 mode text NOT NULL CHECK(mode IN ('execute','receipt','inspect','recover')),
 authorization_id text NOT NULL CHECK(authorization_id ~ '^[A-Za-z0-9_-]{1,96}$'),
 claim_id text NOT NULL CHECK(claim_id ~ '^[A-Za-z0-9_-]{1,96}$'),
 action text NOT NULL CHECK(action IN ('startAuth','cancelAuth','sendOTP','checkOTP',
 'refreshLocked','unlock','createQR','approveQR','claimQR','beginEdit','changeIdentity',
 'restart','restartAccount','register')),
 operation text NOT NULL CHECK(length(operation) BETWEEN 1 AND 256 AND operation<>claim_id),
 binding text NOT NULL CHECK(binding ~ '^[A-Za-z0-9_-]{43}$'),
 request_tag bytea NOT NULL CHECK(octet_length(request_tag)=32),
 certificate_hash bytea NOT NULL CHECK(octet_length(certificate_hash)=32),
 policy_revision bigint NOT NULL CHECK(policy_revision>0),
 device text NOT NULL, installation text NOT NULL,
 revoked_at timestamptz CHECK(isfinite(revoked_at)),
 consumed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 valid_until timestamptz NOT NULL CHECK(isfinite(valid_until)),
 PRIMARY KEY(environment,key_id,nonce),
 UNIQUE(environment,authorization_id),
 FOREIGN KEY(environment,key_id) REFERENCES authority.entry_device_key,
 CHECK((action='restart' AND mode IN ('inspect','recover'))
    OR (action='restartAccount' AND mode IN ('recover','execute'))
    OR (action NOT IN ('restart','restartAccount') AND mode IN ('execute','receipt'))),
 CHECK(valid_until>consumed_at AND valid_until<=consumed_at+INTERVAL '30 seconds')
);
-- The PIN unlock and its one authorized restartAccount dispatch share the
-- signed origin claim and operation. Each has exactly one execute namespace.
CREATE UNIQUE INDEX entry_one_command ON authority.entry_nonce(environment,claim_id,(action='restartAccount'))
 WHERE mode='execute';
CREATE UNIQUE INDEX entry_one_operation ON authority.entry_nonce(environment,operation,(action='restartAccount'))
 WHERE mode='execute';
-- Only signed read-only inspections may repeat an operation with a fresh
-- nonce. Every restart dispatch consumes both a unique command and operation.
-- An uncertain result must be reconciled with a separate recovery permit.
-- Only the revocation authority may execute this irreversible transition.
-- UPDATE conflicts with the same row locked by both receipt and command.
-- A serializable reader with an older snapshot must abort on that conflict.
CREATE FUNCTION authority.revoke_entry(env text,auth_id text)
 RETURNS timestamptz LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $$
 UPDATE authority.entry_nonce SET revoked_at=clock_timestamp()
 WHERE environment=env AND authorization_id=auth_id AND revoked_at IS NULL
 RETURNING revoked_at
$$;
REVOKE ALL ON FUNCTION authority.revoke_entry(text,text) FROM PUBLIC;
REVOKE ALL ON TABLE authority.entry_nonce FROM PUBLIC;
-- Lock by a single issuance ID, or by the protected original operation
-- when recovering its receipt or checking an OTP challenge. A later OTP
-- may outlive the original admission window. The caller checks its own
-- deadline as well as challenge expiration and the original final claim.
CREATE FUNCTION authority.lock_entry_nonce(env text,auth_id text,original_op text)
 RETURNS SETOF authority.entry_nonce LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $$
 SELECT n.* FROM authority.entry_nonce n
 WHERE n.environment=env AND n.revoked_at IS NULL
 AND ((original_op IS NULL AND n.authorization_id=auth_id)
      OR (auth_id IS NULL AND n.operation=original_op AND n.mode='execute'
          AND n.action NOT IN ('restart','restartAccount')))
 FOR SHARE OF n
$$;
REVOKE ALL ON FUNCTION authority.lock_entry_nonce(text,text,text) FROM PUBLIC;
-- Dedicated restart readers cannot take row locks or acquire command
-- permissions. Their serializable primary snapshot must still name the
-- exact live admission. The issuer's live fence spans the response.
CREATE FUNCTION authority.inspect_restart_admission(env text,auth_id text,
  key_ref bytea,token_nonce bytea,command_id text,kind text,op text,tag text,
  cert_hash bytea,revision_number bigint,deadline timestamptz)
 RETURNS boolean LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $$
 SELECT current_setting('transaction_read_only')='on'
 AND current_setting('transaction_isolation')='serializable' AND NOT pg_is_in_recovery()
 AND EXISTS (
 SELECT FROM authority.entry_nonce n JOIN authority.entry_device_key k
 ON (k.environment,k.key_id)=(n.environment,n.key_id)
 JOIN d1.control p ON p.singleton AND p.environment=n.environment
 WHERE n.environment=env AND n.authorization_id=auth_id AND n.key_id=key_ref AND n.nonce=token_nonce
 AND n.mode IN ('inspect','recover') AND n.action=kind AND n.action IN ('restart','restartAccount')
 AND n.claim_id=command_id AND n.operation=op AND n.binding=tag AND n.certificate_hash=cert_hash
 AND n.policy_revision=revision_number AND p.revision=n.policy_revision AND n.valid_until=deadline
 AND n.revoked_at IS NULL AND n.consumed_at<=clock_timestamp() AND n.valid_until>clock_timestamp()
 AND k.installation=n.installation AND k.device=n.device AND k.certificate_hash=n.certificate_hash
 AND k.revoked_at IS NULL AND k.not_before<=clock_timestamp() AND k.not_after>=n.valid_until)
$$;
REVOKE ALL ON FUNCTION authority.inspect_restart_admission(text,text,bytea,bytea,text,text,text,text,bytea,bigint,timestamptz) FROM PUBLIC;
