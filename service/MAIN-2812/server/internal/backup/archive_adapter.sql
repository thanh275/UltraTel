-- OFFLINE ONLY. Two independent PostgreSQL clusters. Apply each labeled
-- section only at its destination. The adapter rejects a co-located schema.
-- BEGIN CAPTURE PRIMARY
CREATE SCHEMA h3;
REVOKE ALL ON SCHEMA h3 FROM PUBLIC;
CREATE TABLE h3.capture (
 environment text NOT NULL, snapshot text NOT NULL, job text NOT NULL,
 body bytea NOT NULL CHECK(octet_length(body) BETWEEN 1 AND 16777216),
 signature bytea NOT NULL CHECK(octet_length(signature)=64),
 PRIMARY KEY(environment,snapshot), UNIQUE(environment,job)
);
-- Store only encrypted archive bytes. Chunk and inventory writers are part
-- of the same atomic publication as the signed manifest.
CREATE TABLE h3.chunk (
 environment text NOT NULL, snapshot text NOT NULL, item text NOT NULL,
 ordinal bigint NOT NULL CHECK(ordinal>=0),
 data bytea NOT NULL CHECK(octet_length(data) BETWEEN 1 AND 1048576),
 PRIMARY KEY(environment,snapshot,item,ordinal),
 FOREIGN KEY(environment,snapshot) REFERENCES h3.capture
);
CREATE TABLE h3.inventory (
 environment text NOT NULL, snapshot text NOT NULL,
 ordinal bigint NOT NULL CHECK(ordinal>=0),
 body bytea NOT NULL CHECK(octet_length(body) BETWEEN 1 AND 65536),
 PRIMARY KEY(environment,snapshot,ordinal),
 FOREIGN KEY(environment,snapshot) REFERENCES h3.capture
);
-- Record only a non-reversible reference for each one-use authorization.
CREATE TABLE h3.claim (
 environment text NOT NULL, nonce bytea NOT NULL CHECK(octet_length(nonce)=32),
 action text NOT NULL CHECK(action IN ('capture','restore')),
 job text NOT NULL, snapshot text NOT NULL,
 binding bytea NOT NULL CHECK(octet_length(binding)=32),
 claimed timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(environment,nonce), UNIQUE(environment,action,job),
 FOREIGN KEY(environment,snapshot) REFERENCES h3.capture
);
REVOKE ALL ON ALL TABLES IN SCHEMA h3 FROM PUBLIC;
-- Only the exporter can insert capture data. The separate adapter role can
-- read immutable records and insert claims. No ownership, RLS or mutations.
-- END CAPTURE PRIMARY

-- BEGIN INDEPENDENT DELETION LEDGER
CREATE SCHEMA h3_evidence;
REVOKE ALL ON SCHEMA h3_evidence FROM PUBLIC;
CREATE TABLE h3_evidence.inventory (
 environment text NOT NULL, snapshot text NOT NULL,
 body bytea NOT NULL CHECK(octet_length(body) BETWEEN 1 AND 4096),
 signature bytea NOT NULL CHECK(octet_length(signature)=64),
 PRIMARY KEY(environment,snapshot)
);
CREATE TABLE h3_evidence.tomb (
 environment text NOT NULL, position numeric(20,0) NOT NULL CHECK(position>0),
 body bytea NOT NULL CHECK(octet_length(body) BETWEEN 1 AND 65536),
 signature bytea NOT NULL CHECK(octet_length(signature)=64),
 PRIMARY KEY(environment,position)
);
CREATE TABLE h3_evidence.head (
 environment text PRIMARY KEY,
 body bytea NOT NULL CHECK(octet_length(body) BETWEEN 1 AND 4096),
 signature bytea NOT NULL CHECK(octet_length(signature)=64)
);
REVOKE ALL ON ALL TABLES IN SCHEMA h3_evidence FROM PUBLIC;
-- Independent authority appends every deletion and replaces the signed
-- head in the same transaction. Archive readers have SELECT only.
-- END INDEPENDENT DELETION LEDGER
