-- Offline, after d1 and authority. D1 can stage a profile before the
-- principal is admitted in the very same enrollment transaction.
CREATE TABLE authority.person (
 environment text NOT NULL, account_id text NOT NULL REFERENCES d1.accounts(id),
 generation bigint NOT NULL CHECK(generation>0),
 revision bigint NOT NULL CHECK(revision>0),
 qr_index text NOT NULL CHECK(qr_index ~ '^[0-9a-f]{64}$'),
 sealed bytea NOT NULL CHECK(octet_length(sealed) BETWEEN 1 AND 4194336),
 PRIMARY KEY(environment,account_id,generation),
 UNIQUE(environment,qr_index)
);
REVOKE ALL ON authority.person FROM PUBLIC;
