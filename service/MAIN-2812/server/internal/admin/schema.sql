-- PostgreSQL, per environment. Offline DDL only: no credentials, grants or seed rows.
-- Metadata writers must lock the singleton first and bump row versions on each mutation.
CREATE SCHEMA d1;
CREATE TABLE d1.control (
 singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton),
 environment text NOT NULL, revision bigint NOT NULL CHECK(revision BETWEEN 1 AND 9007199254740991),
 settings jsonb NOT NULL CHECK(jsonb_typeof(settings)='object')
);
CREATE TABLE d1.accounts (
 id text PRIMARY KEY, generation bigint NOT NULL CHECK(generation>0),
 version bigint NOT NULL CHECK(version>0), epoch bigint NOT NULL CHECK(epoch>0),
 status text NOT NULL CHECK(status IN ('active','locked','terminated')),
 label text NOT NULL, username text NOT NULL, phone_index text NOT NULL,
 registered timestamptz NOT NULL, last_seen timestamptz,
 devices integer NOT NULL CHECK(devices>=0), quota_bytes bigint CHECK(quota_bytes BETWEEN 0 AND 9007199254740991)
);
CREATE TABLE d1.groups (
 id text PRIMARY KEY, version bigint NOT NULL CHECK(version>0), label text NOT NULL,
 owner_id text NOT NULL, members integer NOT NULL CHECK(members>0), created timestamptz NOT NULL,
 status text NOT NULL CHECK(status IN ('active','locked'))
);
CREATE TABLE d1.applications (
 id text PRIMARY KEY, version bigint NOT NULL CHECK(version>0), label text NOT NULL,
 created timestamptz NOT NULL, status text NOT NULL CHECK(status IN ('pending','approved','rejected','consumed'))
);
CREATE TABLE d1.metrics (
 name text NOT NULL, measured timestamptz NOT NULL, value bigint CHECK(value>=0),
 status text CHECK(status IN ('ok','warning','down','unknown')), PRIMARY KEY(name,measured),
 CHECK(value IS NOT NULL OR status IS NOT NULL)
);
CREATE TABLE d1.previews (
 id text PRIMARY KEY, binding text NOT NULL, deadline timestamptz NOT NULL
);
CREATE TABLE d1.audit (
 seq bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, id text NOT NULL, at_time timestamptz NOT NULL DEFAULT clock_timestamp(),
 actor text NOT NULL, action text NOT NULL, target text NOT NULL, reason text NOT NULL,
 before_revision bigint NOT NULL, after_revision bigint NOT NULL,
 outcome text NOT NULL CHECK(outcome IN ('committed','queued','rejected','verified','delivered','failed')),
 binding text NOT NULL, change text NOT NULL
);
CREATE UNIQUE INDEX audit_once ON d1.audit(id) WHERE outcome IN ('committed','queued');
CREATE INDEX audit_subject ON d1.audit(target,seq DESC);
CREATE FUNCTION d1.no_edit() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'append only'; END;
$$;
CREATE TRIGGER append_only BEFORE UPDATE OR DELETE OR TRUNCATE ON d1.audit FOR EACH STATEMENT EXECUTE FUNCTION d1.no_edit();
REVOKE ALL ON ALL TABLES IN SCHEMA d1 FROM PUBLIC;
CREATE TABLE d1.outbox (
 id text NOT NULL, recipient text NOT NULL, generation bigint NOT NULL,
 topic text NOT NULL, target text NOT NULL, revision bigint NOT NULL, payload jsonb NOT NULL,
 status text NOT NULL CHECK(status IN ('queued','delivered','failed','verified')),
 created timestamptz NOT NULL DEFAULT clock_timestamp(), updated timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(id,recipient,generation)
);
CREATE INDEX queued ON d1.outbox(created) WHERE status='queued';
CREATE UNIQUE INDEX one_backup ON d1.outbox(topic) WHERE topic='backup.run' AND status='queued';
CREATE TABLE d1.backups (
 snapshot text PRIMARY KEY, job text UNIQUE NOT NULL, captured timestamptz NOT NULL, completed timestamptz NOT NULL,
 high_water numeric(20,0) NOT NULL, bytes bigint NOT NULL CHECK(bytes>0), items integer NOT NULL CHECK(items>0),
 CHECK(completed>=captured)
);
-- External deployer: NO schema/table ownership, truncate, DDL, or audit UPDATE/DELETE for application roles.
