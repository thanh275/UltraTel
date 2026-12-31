-- Restricted key-counter primary, provisioned offline. A key commitment
-- names one uniformly random KMS key globally, even across purposes. Never
-- delete, reset counters or reuse retired material. Only the migration
-- authority can install descriptors. The counter client may SELECT the
-- descriptor columns and EXECUTE both use functions, never UPDATE.
CREATE TABLE authority.row_keys (
 environment text NOT NULL CHECK(environment='staging'),
 purpose text NOT NULL CHECK(purpose ~ '^[a-z_]{1,32}$'),
 version bigint NOT NULL CHECK(version BETWEEN 1 AND 4294967295),
 epoch bigint NOT NULL CHECK(epoch>0),
 key_commitment bytea NOT NULL UNIQUE CHECK(octet_length(key_commitment)=32),
 descriptor bytea NOT NULL CHECK(octet_length(descriptor) BETWEEN 1 AND 2048),
 signature bytea NOT NULL CHECK(octet_length(signature)=64),
 max_uses bigint NOT NULL CHECK(max_uses BETWEEN 1 AND 4294967295),
 seal_uses bigint NOT NULL DEFAULT 0 CHECK(seal_uses BETWEEN 0 AND max_uses),
 can_seal boolean NOT NULL, revoked_at timestamptz CHECK(isfinite(revoked_at)),
 PRIMARY KEY(environment,purpose,version),
 CHECK (revoked_at IS NULL OR NOT can_seal)
);
CREATE UNIQUE INDEX row_single_active ON authority.row_keys(environment,purpose) WHERE can_seal;
CREATE FUNCTION authority.reserve_row_use(env text,domain_name text,ver bigint,
 serial bigint,commitment bytea,body bytea,sig bytea,ceiling bigint)
 RETURNS bigint LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $$
 UPDATE authority.row_keys SET seal_uses=seal_uses+1
 WHERE environment=env AND purpose=domain_name AND version=ver AND epoch=serial
 AND key_commitment=commitment AND descriptor=body AND signature=sig AND max_uses=ceiling
 AND can_seal AND revoked_at IS NULL AND seal_uses<max_uses
 RETURNING seal_uses
$$;
REVOKE ALL ON TABLE authority.row_keys FROM PUBLIC;
REVOKE ALL ON FUNCTION authority.reserve_row_use(text,text,bigint,bigint,bytea,bytea,bytea,bigint) FROM PUBLIC;
-- Hold shared access until authenticated encryption or decryption returns.
-- Revocation and rotation UPDATE this same row and serialize with that hold.
CREATE FUNCTION authority.hold_row_key(env text,domain_name text,ver bigint,
 serial bigint,commitment bytea,body bytea,ceiling bigint,writing boolean)
 RETURNS TABLE(locked_at timestamptz,attestation bytea)
 LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $$
 SELECT clock_timestamp(),signature FROM authority.row_keys
 WHERE environment=env AND purpose=domain_name AND version=ver AND epoch=serial
 AND key_commitment=commitment AND descriptor=body AND max_uses=ceiling
 AND revoked_at IS NULL AND (NOT writing OR can_seal) FOR SHARE
$$;
REVOKE ALL ON FUNCTION authority.hold_row_key(text,text,bigint,bigint,bytea,bytea,bigint,boolean) FROM PUBLIC;

-- The independent retirement role can stop sealing or revoke all access.
-- Neither transition can reset the quota or reactivate a retired key.
CREATE FUNCTION authority.retire_row_key(env text,domain_name text,ver bigint,
 serial bigint,commitment bytea,stop_reads boolean)
 RETURNS boolean LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $$
 UPDATE authority.row_keys SET can_seal=false,
 revoked_at=CASE WHEN stop_reads THEN clock_timestamp() ELSE NULL END
 WHERE environment=env AND purpose=domain_name AND version=ver AND epoch=serial
 AND key_commitment=commitment AND revoked_at IS NULL AND stop_reads IS NOT NULL
 AND (can_seal OR stop_reads)
 RETURNING true
$$;
REVOKE ALL ON FUNCTION authority.retire_row_key(text,text,bigint,bigint,bytea,boolean) FROM PUBLIC;
