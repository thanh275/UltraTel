-- Owner-only offline migration for one isolated staging primary.
-- Apply after d1, authority.principal/device, m2 journal, quota ledger,
-- message rows, reference leases, object read tables, authority.room and
-- authority.finished_object. Install before the object writer is enabled.
-- Grant the role SELECT and INSERT on these three tables plus UPDATE
-- (step,started,finished,published) on object_upload and UPDATE (used_at)
-- on object_artifact. Expired artifacts are for owner maintenance only.
-- No runtime DELETE and no delivery role writes.
CREATE TABLE authority.object_upload (
 environment text NOT NULL, zone text NOT NULL,
 object_id text NOT NULL CHECK(object_id<>''), upload_id text NOT NULL CHECK(upload_id<>''),
 namespace text NOT NULL CHECK(namespace ~ '^[a-f0-9]{64}$'),
 scope_hash bytea NOT NULL CHECK(octet_length(scope_hash)=32),
 sealed bytea NOT NULL CHECK(octet_length(sealed) BETWEEN 33 AND 4194336),
 step bigint NOT NULL DEFAULT 0 CHECK(step BETWEEN 0 AND 9007199254740991),
 started text UNIQUE REFERENCES m2.operations(event_id) DEFERRABLE INITIALLY DEFERRED,
 finished text UNIQUE REFERENCES m2.operations(event_id) DEFERRABLE INITIALLY DEFERRED,
 published text UNIQUE REFERENCES m2.operations(event_id) DEFERRABLE INITIALLY DEFERRED,
 -- The outer StoreFinished inserts the physical row later in this unit.
 finished_object_id text GENERATED ALWAYS AS (CASE WHEN finished IS NOT NULL THEN object_id END) STORED,
 FOREIGN KEY(environment,zone,finished_object_id) REFERENCES authority.finished_object(environment,zone,object_id)
 DEFERRABLE INITIALLY DEFERRED,
 PRIMARY KEY(environment,zone,object_id),
 UNIQUE(environment,zone,upload_id), UNIQUE(environment,namespace),
 CHECK((step=0)=(started IS NULL)),
 CHECK(finished IS NULL OR (started IS NOT NULL AND step>1 AND finished<>started)),
 CHECK(published IS NULL OR (finished IS NOT NULL AND published<>started AND published<>finished))
);

-- Purpose, scope, environment, zone and opaque key are authenticated by
-- the object row cipher. Only used_at may change. Receipt rows remain
-- available for exact retries. A failed transaction rolls back consumption.
CREATE TABLE authority.object_artifact (
 environment text NOT NULL, zone text NOT NULL,
 purpose text NOT NULL CHECK(purpose IN ('inventory','publication','receipt','put','window','page','cursor','link')),
 handle text NOT NULL CHECK(handle<>''),
 scope_hash bytea NOT NULL CHECK(octet_length(scope_hash)=32),
 sealed bytea NOT NULL CHECK(octet_length(sealed) BETWEEN 33 AND 4194336),
 event_id text REFERENCES m2.operations(event_id) DEFERRABLE INITIALLY DEFERRED,
 until_at timestamptz, used_at timestamptz,
 PRIMARY KEY(environment,zone,purpose,handle),
 CHECK((purpose IN ('receipt','put'))=(event_id IS NOT NULL)),
 CHECK(purpose<>'receipt' OR handle=event_id),
 CHECK((purpose IN ('link','receipt'))=(until_at IS NULL)),
 CHECK(used_at IS NULL OR (until_at IS NOT NULL AND used_at<until_at))
);
CREATE INDEX object_artifact_expiry ON authority.object_artifact(environment,zone,until_at)
 WHERE until_at IS NOT NULL;

-- Exact room and message binding for expiry and protected postcommit
-- delivery. The operation itself and quota owner denials remain in m2.
CREATE TABLE authority.object_publication (
 environment text NOT NULL, zone text NOT NULL, room text NOT NULL, ref text NOT NULL,
 message_id text NOT NULL, item_seq bigint NOT NULL CHECK(item_seq BETWEEN 1 AND 9007199254740991),
 event_id text PRIMARY KEY REFERENCES m2.operations(event_id) DEFERRABLE INITIALLY DEFERRED,
 envelope text NOT NULL UNIQUE REFERENCES m2.reference_leases(ref),
 expires timestamptz, sealed bytea NOT NULL CHECK(octet_length(sealed) BETWEEN 33 AND 4194336),
 UNIQUE(environment,zone,room,ref), UNIQUE(environment,zone,room,message_id),
 UNIQUE(environment,zone,room,item_seq), FOREIGN KEY(room,ref) REFERENCES m2.object_refs(room,ref),
 FOREIGN KEY(room,message_id) REFERENCES m2.message_rows(room,id)
);
CREATE INDEX object_publication_expiry ON authority.object_publication(environment,zone,expires) WHERE expires IS NOT NULL;
REVOKE ALL ON authority.object_upload,authority.object_artifact,authority.object_publication FROM PUBLIC;
