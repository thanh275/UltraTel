-- Apply once after CallRowsDDL on the same private PostgreSQL primary.
-- This is a single environment and writer, like m4.writer and m4.operations.
-- Grant the chat writer no authority to provision identities or capabilities.
REVOKE ALL ON SCHEMA m4 FROM PUBLIC;
CREATE UNIQUE INDEX operations_event_id ON m4.operations(event_id);
CREATE TABLE m4.call_state (
  id text PRIMARY KEY CHECK(id<>''),
  revision bigint NOT NULL CHECK(revision>0),
  data bytea NOT NULL CHECK(octet_length(data) BETWEEN 29 AND 4194304)
);
CREATE TABLE m4.call_leg (
  actor text NOT NULL, generation bigint NOT NULL CHECK(generation>0),
  call_id text NOT NULL REFERENCES m4.call_state(id),
  PRIMARY KEY(actor,generation)
);
CREATE INDEX call_leg_by_call ON m4.call_leg(call_id);
CREATE TABLE m4.call_history (
  id text PRIMARY KEY CHECK(id<>''),
  sequence bigint NOT NULL UNIQUE CHECK(sequence>0),
  data bytea NOT NULL CHECK(octet_length(data) BETWEEN 29 AND 4194304)
);
CREATE TABLE m4.call_barrier (
  binding bytea PRIMARY KEY CHECK(octet_length(binding)=32),
  through_epoch bigint NOT NULL CHECK(through_epoch>0)
);
CREATE TABLE m4.call_erasure (
  id text NOT NULL, room text NOT NULL, sequence bigint NOT NULL CHECK(sequence>0),
  viewer text NOT NULL, generation bigint NOT NULL CHECK(generation>0),
  PRIMARY KEY(id,viewer,generation)
);
-- The private proof issuer can provision only after fresh A3 authentication.
-- A control reference never unlocks a session or grants media access.
CREATE TABLE m4.call_control (
  reference bytea PRIMARY KEY CHECK(octet_length(reference)=32),
  owner_digest bytea NOT NULL CHECK(octet_length(owner_digest)=32),
  call_id text NOT NULL, kind text NOT NULL CHECK(kind IN ('leg','ring')),
  seat bigint NOT NULL CHECK(seat>=0), epoch bigint NOT NULL CHECK(epoch>0),
  expires timestamptz NOT NULL CHECK(isfinite(expires)),
  used_at timestamptz,
  CHECK((kind='ring' AND seat=0) OR (kind='leg' AND seat>0 AND seat<=epoch))
);
CREATE TABLE m4.call_request (
  proof bytea PRIMARY KEY CHECK(octet_length(proof)=32),
  owner_digest bytea NOT NULL CHECK(octet_length(owner_digest)=32),
  command_digest bytea NOT NULL CHECK(octet_length(command_digest)=32),
  control bytea UNIQUE REFERENCES m4.call_control(reference),
  expires timestamptz NOT NULL CHECK(isfinite(expires)),
  event text UNIQUE
);
-- No grant, raw media handle, session, body or credential in these tables.
CREATE TABLE m4.call_event (
  event text PRIMARY KEY REFERENCES m4.operations(event_id) DEFERRABLE INITIALLY DEFERRED,
  proof bytea UNIQUE NOT NULL REFERENCES m4.call_request(proof),
  subject text NOT NULL,
  revision bigint NOT NULL CHECK(revision>0),
  decided timestamptz NOT NULL CHECK(isfinite(decided)),
  seat bigint NOT NULL CHECK(seat>=0), epoch bigint NOT NULL CHECK(epoch>=seat),
  result_digest bytea NOT NULL CHECK(octet_length(result_digest)=32)
);
CREATE TABLE m4.call_outbox (
  sequence bigint GENERATED ALWAYS AS IDENTITY UNIQUE CHECK(sequence BETWEEN 1 AND 9007199254740991),
  event text NOT NULL REFERENCES m4.call_event(event),
  ordinal integer NOT NULL CHECK(ordinal>=0),
  kind text NOT NULL, call_id text NOT NULL, room text NOT NULL,
  recipient text, generation bigint,
  revision bigint NOT NULL CHECK(revision>0),
  seat bigint NOT NULL CHECK(seat>=0),
  revoked_through bigint NOT NULL CHECK(revoked_through>=0),
  binding bytea,
  PRIMARY KEY(event,ordinal),
  CHECK((kind IN ('rtc.revoked','room.removed','room.requestMic') AND seat>0
    AND binding IS NOT NULL AND octet_length(binding)=32)
    OR (kind NOT IN ('rtc.revoked','room.removed','room.requestMic') AND seat=0 AND binding IS NULL)),
  CHECK((kind='rtc.revoked' AND revoked_through>=seat)
    OR (kind<>'rtc.revoked' AND revoked_through=0)),
  CHECK((recipient IS NOT NULL AND recipient<>'' AND generation IS NOT NULL AND generation>0)
    OR (kind='room.invited' AND recipient IS NULL AND generation IS NULL))
);
CREATE TABLE m4.call_page (
  reference bytea PRIMARY KEY CHECK(octet_length(reference)=32),
  owner_digest bytea NOT NULL CHECK(octet_length(owner_digest)=32),
  through_seq bigint NOT NULL, before_seq bigint NOT NULL,
  expires timestamptz NOT NULL CHECK(isfinite(expires)),
  CHECK(before_seq>0 AND before_seq<=through_seq)
);
REVOKE ALL ON ALL TABLES IN SCHEMA m4 FROM PUBLIC;
-- Keep issuer and reference grants private. History retention covers erasures
-- independently of encrypted rows. Keep operation and device proof replay fences.
