-- The immutable finished version is the physical object authority. Grants
-- and logical references remain exclusively in ObjectReadDDL. Provision
-- before finishing transfers or enabling publication and collection.
CREATE TABLE authority.finished_object (
 environment text NOT NULL, zone text NOT NULL, object_id text NOT NULL,
 object_version text NOT NULL CHECK(object_version<>''), revision bigint NOT NULL CHECK(revision BETWEEN 1 AND 3),
 sealed bytea NOT NULL CHECK(octet_length(sealed) BETWEEN 1 AND 4194336),
 PRIMARY KEY(environment,zone,object_id)
);
REVOKE ALL ON authority.finished_object FROM PUBLIC;
