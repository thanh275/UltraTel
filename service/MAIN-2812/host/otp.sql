-- Offline PostgreSQL DDL after d1. All identifiers are opaque references.
-- Always protect issue_op, device and operation_id before persistence.
CREATE SCHEMA otp;
REVOKE ALL ON SCHEMA otp FROM PUBLIC;

-- Serialize destination and device budget checks with challenge reservation.
-- Count issued rows across flows and states within each environment and channel.
-- Retire the prior challenge atomically on resend. Fence stale completions by
-- challenge_id and expected state. Unknown dispatches never retry implicitly.
CREATE TABLE otp.challenge (
 environment text NOT NULL CHECK(environment ~ '^[A-Za-z0-9_-]{1,96}$'),
 challenge_id text NOT NULL CHECK(challenge_id ~ '^[A-Za-z0-9_-]{1,96}$'),
 flow_id text NOT NULL CHECK(flow_id ~ '^[A-Za-z0-9_-]{1,96}$'),
 device text NOT NULL CHECK(device ~ '^[A-Za-z0-9_-]{1,96}$'),
 destination_ref text NOT NULL CHECK(destination_ref ~ '^[A-Za-z0-9_-]{1,96}$'),
 purpose text NOT NULL,
 channel text NOT NULL,
 issue_op text NOT NULL CHECK(issue_op ~ '^[A-Za-z0-9_-]{1,96}$'),
 issued_at timestamptz NOT NULL,
 expires_at timestamptz NOT NULL,
 retry_at timestamptz NOT NULL,
 state text NOT NULL DEFAULT 'queued' CHECK(state IN ('queued','sending','ready','consumed','retired','unknown')),
 tag bytea,
 PRIMARY KEY(environment,challenge_id),
 UNIQUE(challenge_id),
 UNIQUE(environment,issue_op),
 CHECK(expires_at > issued_at AND expires_at <= issued_at + INTERVAL '10 minutes'),
 CHECK(retry_at > issued_at),
 CHECK((channel = 'sms' AND purpose IN ('signup','new_owner','change_phone')) OR
       (channel = 'email' AND purpose IN ('signup','new_owner','login','change_email','change_open','change_erase'))),
 CHECK(tag IS NULL OR (octet_length(tag) = 32 AND channel = 'email' AND state IN ('sending','ready'))),
 CHECK(channel <> 'email' OR state <> 'ready' OR tag IS NOT NULL)
);
CREATE UNIQUE INDEX challenge_active_flow ON otp.challenge (environment,flow_id)
 WHERE state IN ('queued','sending','ready');
CREATE INDEX challenge_destination_budget ON otp.challenge (environment,destination_ref,channel,issued_at);
CREATE INDEX challenge_device_budget ON otp.challenge (environment,device,channel,issued_at);

-- Consume a staged proof once, atomically with the bound challenge transition.
-- Retain replay_tag as a stable tombstone across challenges and resends.
CREATE TABLE otp.proof (
 environment text NOT NULL CHECK(environment ~ '^[A-Za-z0-9_-]{1,96}$'),
 -- The exact signed checkOTP key, distinct from the narrower issue_op.
 -- C collation keeps the visible ASCII range independent of locale.
 operation_id text NOT NULL CHECK(octet_length(operation_id) BETWEEN 1 AND 256
   AND operation_id COLLATE "C" !~ '[^!-~]|,'),
 challenge_id text NOT NULL,
 matched boolean NOT NULL,
 staged_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 consumed_at timestamptz,
 replay_tag bytea CHECK(replay_tag IS NULL OR octet_length(replay_tag) = 32),
 PRIMARY KEY(environment,operation_id),
 FOREIGN KEY(environment,challenge_id) REFERENCES otp.challenge (environment,challenge_id),
 UNIQUE(environment,replay_tag)
);

CREATE TABLE otp.suppressed (
 environment text NOT NULL CHECK(environment ~ '^[A-Za-z0-9_-]{1,96}$'),
 destination_ref text NOT NULL CHECK(destination_ref ~ '^[A-Za-z0-9_-]{1,96}$'),
 reason text NOT NULL CHECK(reason IN ('bounce','complaint')),
 observed_at timestamptz NOT NULL,
 PRIMARY KEY(environment,destination_ref)
);
REVOKE ALL ON TABLE otp.challenge, otp.proof, otp.suppressed FROM PUBLIC;
