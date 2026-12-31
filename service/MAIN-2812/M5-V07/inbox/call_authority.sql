-- After authority.sql. Use one PostgreSQL primary. D1 comes first in
-- mutations. Only the canonical G1 and profile writers can publish their
-- projections, in the same transaction as the corresponding domain change.
CREATE TABLE authority.call_room (
  environment text NOT NULL, id text NOT NULL,
  version bigint NOT NULL CHECK(version>0),
  kind text NOT NULL CHECK(kind IN ('direct','group')),
  data bytea NOT NULL CHECK(octet_length(data) BETWEEN 29 AND 4194304),
  PRIMARY KEY(environment,id)
);
CREATE TABLE authority.call_person (
  environment text NOT NULL, account_id text NOT NULL,
  generation bigint NOT NULL CHECK(generation>0),
  version bigint NOT NULL CHECK(version>0),
  data bytea NOT NULL CHECK(octet_length(data) BETWEEN 29 AND 4194304),
  PRIMARY KEY(environment,account_id,generation),
  FOREIGN KEY(environment,account_id,generation) REFERENCES authority.principal
);
-- Only the authenticated RT supervisor may publish its own short-lived
-- route evidence. Reader roles cannot extend it or turn on a capability.
CREATE TABLE authority.call_transport (
  environment text PRIMARY KEY, revision bigint NOT NULL CHECK(revision>0),
  observed_at timestamptz NOT NULL CHECK(isfinite(observed_at)),
  expires timestamptz NOT NULL CHECK(isfinite(expires)),
  protected boolean NOT NULL, ready boolean NOT NULL, relay boolean NOT NULL,
  sfu boolean NOT NULL, direct boolean NOT NULL, approved boolean NOT NULL,
  relay_only boolean NOT NULL,
  CHECK(expires>observed_at AND expires<=observed_at+interval '20 seconds')
);
REVOKE ALL ON authority.call_room, authority.call_person, authority.call_transport FROM PUBLIC;
