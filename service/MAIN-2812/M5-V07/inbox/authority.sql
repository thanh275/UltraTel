-- Offline migration after d1; not a grant, seed, or activation script.
-- Keep all writers on the same primary. Lock d1.control, then the account,
-- group (if any), principal, device, seat, and scoped rights, in this order.
CREATE SCHEMA authority;
REVOKE ALL ON SCHEMA authority FROM PUBLIC;
CREATE TABLE authority.principal (
 environment text NOT NULL, account_id text NOT NULL, generation bigint NOT NULL CHECK(generation>0),
 pin_epoch bigint NOT NULL CHECK(pin_epoch>0), revision bigint NOT NULL CHECK(revision>0),
 PRIMARY KEY(environment,account_id,generation)
);
-- One current decision per device. The issuer persists only a digest of a
-- high-entropy internal session reference, not an access token, PIN or key.
CREATE TABLE authority.device (
 environment text NOT NULL, account_id text NOT NULL, generation bigint NOT NULL,
 device_id text NOT NULL, session_digest bytea CHECK(octet_length(session_digest)=32),
 platform text NOT NULL CHECK(platform IN ('IP','AN','TA','PA','MC','WN','WB')),
 device_epoch bigint NOT NULL CHECK(device_epoch>0), pin_epoch bigint NOT NULL CHECK(pin_epoch>0),
 issued_epoch bigint NOT NULL CHECK(issued_epoch>0), revision bigint NOT NULL CHECK(revision>0),
 remote_locked boolean NOT NULL, revoked boolean NOT NULL, unlocked boolean NOT NULL,
 failures bigint NOT NULL CHECK(failures>=0), blocked_until timestamptz,
 valid_until timestamptz NOT NULL CHECK(isfinite(valid_until)),
 PRIMARY KEY(environment,account_id,generation,device_id), UNIQUE(environment,session_digest),
 FOREIGN KEY(environment,account_id,generation) REFERENCES authority.principal,
 CHECK(NOT unlocked OR (NOT remote_locked AND NOT revoked AND session_digest IS NOT NULL)),
 CHECK(NOT revoked OR session_digest IS NULL)
);
-- The official room is read-only, with exactly one subject, never a group.
CREATE TABLE authority.official (
 environment text NOT NULL, account_id text NOT NULL, generation bigint NOT NULL,
 room_id text NOT NULL, revision bigint NOT NULL CHECK(revision>0), active boolean NOT NULL,
 history_floor bigint NOT NULL CHECK(history_floor>=0), cleared bigint NOT NULL CHECK(cleared>=0),
 cutover bigint NOT NULL CHECK(cutover>=0),
 PRIMARY KEY(environment,account_id,generation), UNIQUE(environment,room_id),
 FOREIGN KEY(environment,account_id,generation) REFERENCES authority.principal
);
-- These are the actual revocable permissions, not queue entries. The domain
-- issues rights in the same transaction as its own authorization and MUST
-- consume them through CheckLease. A room id is obligatory for group rights.
CREATE TABLE authority.lease (
 environment text NOT NULL, domain text NOT NULL CHECK(domain IN ('group','calls','media','sync')),
 reference text NOT NULL, account_id text NOT NULL, generation bigint NOT NULL,
 device_id text NOT NULL, device_epoch bigint NOT NULL CHECK(device_epoch>0),
 issued_epoch bigint NOT NULL CHECK(issued_epoch>0), room_id text NOT NULL,
 group_id text, valid_until timestamptz NOT NULL CHECK(isfinite(valid_until)),
 revoked_at bigint CHECK(revoked_at>0),
 PRIMARY KEY(environment,domain,reference),
 FOREIGN KEY(environment,account_id,generation,device_id) REFERENCES authority.device,
 CHECK(group_id IS NULL OR (group_id=room_id AND group_id<>'')),
 CHECK(domain<>'group' OR group_id IS NOT NULL)
);
CREATE INDEX by_account ON authority.lease(environment,account_id,generation,domain) WHERE revoked_at IS NULL;
CREATE INDEX by_group ON authority.lease(environment,group_id,domain) WHERE revoked_at IS NULL;
-- Retain a generation fence independent of physical purge; no content here.
CREATE TABLE authority.retired (
 environment text NOT NULL, account_id text NOT NULL, generation bigint NOT NULL CHECK(generation>0),
 policy_revision bigint NOT NULL CHECK(policy_revision>0), account_epoch bigint NOT NULL CHECK(account_epoch>0),
 PRIMARY KEY(environment,account_id,generation)
);
REVOKE ALL ON ALL TABLES IN SCHEMA authority FROM PUBLIC;
-- No public-policy role here. No ownership, DDL, truncate or delete to app
-- roles. A separate migration owner must review column grants and retention.
