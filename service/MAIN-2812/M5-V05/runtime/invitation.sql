-- D1-V05-03 | Proposed PostgreSQL DDL. Never run by the app or the verifier.
-- A1 records already-proven invitation grants, never the code or an OTP.
-- The grant ID is a stable opaque issuer ID; a reissued flow cannot reuse it.
-- One physical database per environment; provision grants independently.
CREATE TABLE d1.invite_grants (
  environment text NOT NULL CHECK (environment ~ '^[A-Za-z0-9_-]{1,96}$'),
  grant_id text NOT NULL CHECK (grant_id ~ '^[A-Za-z0-9_-]{1,96}$'),
  flow_id text NOT NULL CHECK (flow_id ~ '^[A-Za-z0-9_-]{1,96}$'),
  issued timestamptz NOT NULL,
  expires timestamptz NOT NULL CHECK (expires > issued),
  consumed timestamptz CHECK (consumed >= issued AND consumed < expires),
  revoked timestamptz CHECK (revoked >= issued),
  PRIMARY KEY (environment, grant_id),
  UNIQUE (environment, flow_id),
  CHECK (consumed IS NULL OR revoked IS NULL)
);
REVOKE ALL ON d1.invite_grants FROM PUBLIC;
