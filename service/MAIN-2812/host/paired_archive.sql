-- Private paired Mac store. Never apply to D1, the capture server, or
-- the independent deletion ledger. No trigger invokes a transfer or signer.
CREATE SCHEMA mac_archive;
REVOKE ALL ON SCHEMA mac_archive FROM PUBLIC;
CREATE TABLE mac_archive.jobs (
 environment text NOT NULL, job text NOT NULL CHECK(job ~ '^([0-9a-f]{32}|[0-9a-f]{64})$'),
 request bytea NOT NULL CHECK(octet_length(request) BETWEEN 1 AND 4096),
 phase text NOT NULL DEFAULT 'queued' CHECK(phase IN ('queued','running','captured','signing','complete')),
 claim bytea CHECK(octet_length(claim)=32),
 PRIMARY KEY(environment,job), UNIQUE(environment,claim),
 CHECK((phase='queued')=(claim IS NULL))
);
CREATE UNIQUE INDEX mac_archive_active ON mac_archive.jobs(environment)
 WHERE phase IN ('running','captured','signing');
CREATE TABLE mac_archive.history (
 environment text NOT NULL, job text NOT NULL, snapshot text NOT NULL,
 completed timestamptz NOT NULL CHECK(isfinite(completed)),
 receipt bytea NOT NULL CHECK(octet_length(receipt) BETWEEN 1 AND 4096),
 completion bytea NOT NULL CHECK(octet_length(completion) BETWEEN 1 AND 16777216),
 PRIMARY KEY(environment,job), UNIQUE(environment,snapshot), UNIQUE(environment,completed),
 FOREIGN KEY(environment,job) REFERENCES mac_archive.jobs
);
CREATE TABLE mac_archive.proofs (
 environment text NOT NULL, job text NOT NULL,
 capsule bytea NOT NULL CHECK(octet_length(capsule) BETWEEN 1 AND 16777216),
 PRIMARY KEY(environment,job),
 FOREIGN KEY(environment,job) REFERENCES mac_archive.history
);
CREATE FUNCTION mac_archive.protect() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
 IF TG_TABLE_NAME='jobs' AND TG_OP='UPDATE' THEN
  IF OLD.environment=NEW.environment AND OLD.job=NEW.job AND OLD.request=NEW.request
    AND ((OLD.phase='queued' AND NEW.phase='running' AND NEW.claim IS NOT NULL)
     OR (OLD.claim=NEW.claim AND ((OLD.phase='running' AND NEW.phase='captured')
     OR (OLD.phase='captured' AND NEW.phase='signing')
     OR (OLD.phase='signing' AND NEW.phase='complete')))) THEN
   RETURN NEW;
  END IF;
 END IF;
 RAISE EXCEPTION 'immutable archive record';
END;
$$;
CREATE TRIGGER advance_job BEFORE UPDATE OR DELETE ON mac_archive.jobs FOR EACH ROW EXECUTE FUNCTION mac_archive.protect();
CREATE TRIGGER immutable_receipt BEFORE UPDATE OR DELETE ON mac_archive.history FOR EACH ROW EXECUTE FUNCTION mac_archive.protect();
CREATE TRIGGER immutable_proof BEFORE UPDATE OR DELETE ON mac_archive.proofs FOR EACH ROW EXECUTE FUNCTION mac_archive.protect();
REVOKE ALL ON FUNCTION mac_archive.protect() FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA mac_archive FROM PUBLIC;
-- Grant only SELECT, initial INSERT and jobs phase/claim UPDATE to the
-- authenticated paired writer. Never grant ownership, TRUNCATE or DDL.
