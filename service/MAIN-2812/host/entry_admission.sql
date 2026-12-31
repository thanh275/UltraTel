-- Offline hardware attestation registry. Only the independently pinned
-- enrollment issuer writes these public certificates. The admission role
-- can read and lock them but cannot replace a key or reverse a revocation.
CREATE TABLE authority.entry_device_key(
 environment text NOT NULL CHECK(environment='staging'),
 key_id bytea NOT NULL CHECK(octet_length(key_id)=32),
 device text NOT NULL CHECK(device ~ '^[A-Za-z0-9_-]{1,96}$'),
 installation text NOT NULL CHECK(installation ~ '^[A-Za-z0-9_-]{1,96}$'),
 serial bigint NOT NULL CHECK(serial>0),
 certificate bytea NOT NULL CHECK(octet_length(certificate) BETWEEN 1 AND 4096),
 certificate_hash bytea NOT NULL UNIQUE CHECK(octet_length(certificate_hash)=32),
 signature bytea NOT NULL CHECK(octet_length(signature)=64),
 not_before timestamptz NOT NULL CHECK(isfinite(not_before)),
 not_after timestamptz NOT NULL CHECK(isfinite(not_after) AND not_after>not_before),
 revoked_at timestamptz CHECK(isfinite(revoked_at)),
 PRIMARY KEY(environment,key_id),
 UNIQUE(key_id),
 UNIQUE(environment,installation,serial)
);
CREATE UNIQUE INDEX entry_current_installation ON authority.entry_device_key(environment,installation) WHERE revoked_at IS NULL;
CREATE UNIQUE INDEX entry_current_device ON authority.entry_device_key(environment,device) WHERE revoked_at IS NULL;
REVOKE ALL ON TABLE authority.entry_device_key FROM PUBLIC;
-- PostgreSQL row locks normally require UPDATE. These narrow capabilities
-- let admission hold locks without permission to change public keys or
-- revoke them. Only the independent retirement role may call the latter.
CREATE FUNCTION authority.lock_entry_key(env text,kid bytea)
 RETURNS SETOF authority.entry_device_key LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $$
 SELECT k.* FROM authority.entry_device_key k
 WHERE k.environment=env AND k.key_id=kid AND k.revoked_at IS NULL FOR SHARE OF k
$$;
CREATE FUNCTION authority.retire_entry_key(env text,kid bytea,serial_number bigint)
 RETURNS timestamptz LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $$
 UPDATE authority.entry_device_key SET revoked_at=clock_timestamp()
 WHERE environment=env AND key_id=kid AND serial=serial_number AND revoked_at IS NULL
 RETURNING revoked_at
$$;
REVOKE ALL ON FUNCTION authority.lock_entry_key(text,bytea) FROM PUBLIC;
REVOKE ALL ON FUNCTION authority.retire_entry_key(text,bytea,bigint) FROM PUBLIC;
