-- Apply offline after authority.room, m2.operations and m2.reference_leases.
-- The group domain writes before SQLAtom records the operation, on one tx.
CREATE TABLE authority.group_action (
 environment text NOT NULL, room_id text NOT NULL,
 revision bigint NOT NULL CHECK(revision BETWEEN 1 AND 9007199254740991),
 seq bigint NOT NULL CHECK(seq BETWEEN 1 AND 9007199254740991),
 event_id text NOT NULL UNIQUE REFERENCES m2.operations(event_id) DEFERRABLE INITIALLY DEFERRED,
 sealed bytea NOT NULL CHECK(octet_length(sealed) BETWEEN 1 AND 4194336),
 PRIMARY KEY(environment,room_id,revision), UNIQUE(environment,room_id,seq),
 FOREIGN KEY(environment,room_id) REFERENCES authority.room
);
-- Issuer-created material is a typed extension of the existing scoped lease.
-- No second caller-supplied authorization decision is accepted.
CREATE TABLE authority.group_material (
 ref text PRIMARY KEY REFERENCES m2.reference_leases(ref),
 environment text NOT NULL, binding text NOT NULL CHECK(binding ~ '^[a-f0-9]{64}$'),
 sealed bytea NOT NULL CHECK(octet_length(sealed) BETWEEN 1 AND 4194336),
 UNIQUE(environment,binding)
);
-- A clear is a permanent floor for future members even with history enabled.
-- Persist the invalidation work before any asynchronous projection removes data.
CREATE TABLE authority.group_clear (
 environment text NOT NULL, room_id text NOT NULL, revision bigint NOT NULL,
 through bigint NOT NULL CHECK(through>0), work jsonb NOT NULL CHECK(jsonb_typeof(work)='array'),
 PRIMARY KEY(environment,room_id,revision),
 FOREIGN KEY(environment,room_id,revision) REFERENCES authority.group_action DEFERRABLE INITIALLY DEFERRED
);
REVOKE ALL ON authority.group_action,authority.group_material,authority.group_clear FROM PUBLIC;
