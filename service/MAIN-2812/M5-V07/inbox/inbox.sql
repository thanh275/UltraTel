-- Offline PostgreSQL migration; never seed credentials or grant owner rights.
-- Separate N1 role. Do not expose these tables to the public policy reader.
CREATE SCHEMA n1;
REVOKE ALL ON SCHEMA n1 FROM PUBLIC;
CREATE TABLE n1.inbox (
 environment text NOT NULL CHECK(environment ~ '^[A-Za-z0-9_-]{1,96}$'),
 id text NOT NULL CHECK(id ~ '^[0-9a-f]{32}$'),
 recipient text NOT NULL CHECK(recipient ~ '^[A-Za-z0-9_-]{1,96}$'),
 generation bigint NOT NULL CHECK(generation>0),
 reference text NOT NULL CHECK(reference ~ '^[0-9a-f]{64}$'),
 payload_sha text NOT NULL CHECK(payload_sha ~ '^[0-9a-f]{64}$'),
 topic text NOT NULL CHECK(topic IN ('notice.one','notice.all')),
 target text NOT NULL, revision bigint NOT NULL CHECK(revision BETWEEN 1 AND 9007199254740991),
 created timestamptz NOT NULL, staged timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(environment,id,recipient,generation), UNIQUE(environment,reference),
 CHECK(staged>=created), CHECK((topic='notice.one' AND target=recipient) OR (topic='notice.all' AND target='system'))
);
-- Absence of an independently authenticated final is NOT delivery. Store only
-- the terminal evidence needed for retries. No text, device session or secret.
CREATE TABLE n1.final_notice (
 environment text NOT NULL, id text NOT NULL, recipient text NOT NULL, generation bigint NOT NULL,
 outcome text NOT NULL CHECK(outcome IN ('failed','delivered')),
 signed_at text NOT NULL CHECK(length(signed_at) BETWEEN 20 AND 35),
 signature bytea NOT NULL CHECK(octet_length(signature)=64),
 PRIMARY KEY(environment,id,recipient,generation),
 FOREIGN KEY(environment,id,recipient,generation) REFERENCES n1.inbox(environment,id,recipient,generation)
);
REVOKE ALL ON ALL TABLES IN SCHEMA n1 FROM PUBLIC;
-- Allow SELECT, INSERT only for the N1 writer. No DDL, UPDATE, DELETE or
-- TRUNCATE. Purge must follow the independent retirement/retention ledger.
