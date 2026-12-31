-- Reviewed offline by the schema owner, after SubscriptionRowsDDL.
-- One staging primary per environment, in common with the M2 journal.
CREATE TABLE m2.contact_books (
 environment text NOT NULL CHECK(environment<>''),
 owner_id text NOT NULL CHECK(owner_id<>''), generation bigint NOT NULL CHECK(generation>0),
 revision bigint NOT NULL CHECK(revision>0), consent_version bigint NOT NULL CHECK(consent_version>=0),
 sealed bytea NOT NULL CHECK(octet_length(sealed) BETWEEN 33 AND 4194336),
 PRIMARY KEY(environment,owner_id,generation),
 UNIQUE(owner_id,generation)
);
CREATE TABLE m2.contact_permissions (
 environment text NOT NULL CHECK(environment<>''),
 owner_id text NOT NULL CHECK(owner_id<>''), generation bigint NOT NULL CHECK(generation>0),
 device_id text NOT NULL CHECK(device_id<>''), serial bigint NOT NULL CHECK(serial>0),
 grant_serial bigint NOT NULL CHECK(grant_serial BETWEEN 1 AND serial),
 session_digest bytea NOT NULL CHECK(octet_length(session_digest)=32),
 pin_epoch bigint NOT NULL CHECK(pin_epoch>0), device_epoch bigint NOT NULL CHECK(device_epoch>0),
 issued_epoch bigint NOT NULL CHECK(issued_epoch>0), allowed boolean NOT NULL,
 issued_us bigint NOT NULL CHECK(issued_us>0), expires_us bigint NOT NULL CHECK(expires_us>issued_us),
 signature bytea NOT NULL CHECK(octet_length(signature)=64),
 PRIMARY KEY(environment,owner_id,generation,device_id)
);
REVOKE ALL ON m2.contact_books,m2.contact_permissions,m2.contact_subscriptions FROM PUBLIC;
-- The OS attestation writer alone may write contact_permissions. The chat
-- reader needs SELECT plus the minimum privilege required for row locking.
-- Never grant delete on books or proofs, TRUNCATE, DDL or table ownership.
