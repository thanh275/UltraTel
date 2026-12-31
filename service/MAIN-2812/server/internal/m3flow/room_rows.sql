-- Per-environment offline migration after authority + m2. One canonical
-- room namespace and high-water mark for G1, C3, C4, reads and cutover.
-- Backfill the trusted head for preexisting rooms before enabling writers.
CREATE TABLE authority.room (
 environment text NOT NULL,
 room_id text NOT NULL CHECK(room_id<>''),
 kind text NOT NULL CHECK(kind IN ('direct','group','saved')),
 revision bigint NOT NULL CHECK(revision BETWEEN 1 AND 9007199254740991),
 head bigint NOT NULL CHECK(head BETWEEN 0 AND 9007199254740991),
 policy_version bigint NOT NULL CHECK(policy_version BETWEEN 1 AND 9007199254740991),
 policy_unit text NOT NULL CHECK(policy_unit IN ('off','minute','hour','day','month','year')),
 policy_amount integer NOT NULL CHECK((policy_unit='off' AND policy_amount=0) OR (policy_unit<>'off' AND policy_amount>0)),
 effective_after bigint NOT NULL CHECK(effective_after BETWEEN 0 AND head),
 pair_index text CHECK(pair_index ~ '^[a-f0-9]{64}$'),
 sealed bytea NOT NULL CHECK(octet_length(sealed) BETWEEN 1 AND 4194336),
 PRIMARY KEY(environment,room_id), UNIQUE(environment,pair_index),
 CHECK((kind='group')=(pair_index IS NULL))
);
REVOKE ALL ON authority.room FROM PUBLIC;
