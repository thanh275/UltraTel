-- Durable registration work and joined-event receipts. Install offline
-- after m2.contact_books. The normal ChatNext provider owns all dispatch.
CREATE TABLE m2.contact_joins (
 environment text NOT NULL CHECK(environment<>''),
 event_id text NOT NULL CHECK(event_id ~ '^cj_[0-9a-f]{48}$'),
 owner_id text NOT NULL, generation bigint NOT NULL CHECK(generation>0),
 target_id text NOT NULL, target_generation bigint NOT NULL CHECK(target_generation>0),
 consent_version bigint NOT NULL CHECK(consent_version>0),
 phase text NOT NULL CHECK(phase IN ('pending','staged','processed','suppressed')),
 claimant xid8,
 sealed bytea NOT NULL CHECK(octet_length(sealed) BETWEEN 33 AND 4194336),
 PRIMARY KEY(environment,event_id),
 UNIQUE(environment,owner_id,generation,target_id,target_generation),
 FOREIGN KEY(environment,owner_id,generation) REFERENCES m2.contact_books,
 FOREIGN KEY(environment,target_id,target_generation) REFERENCES m2.contact_books,
 CHECK((owner_id,generation)<>(target_id,target_generation)),
 CHECK((phase='pending') OR (phase IN ('processed','suppressed'))=(claimant IS NULL))
);

-- Prevent committing a partial claim, even when a caller forgets Finish.
CREATE FUNCTION m2.contact_join_complete() RETURNS trigger
 LANGUAGE plpgsql SET search_path = pg_catalog AS $body$
BEGIN
 IF NOT EXISTS (SELECT FROM m2.contact_joins j
    WHERE j.environment=NEW.environment AND j.event_id=NEW.event_id
    AND j.claimant IS NULL AND j.phase IN ('pending','processed','suppressed')) THEN
    RAISE EXCEPTION 'incomplete contact transaction';
 END IF;
 RETURN NULL;
END;
$body$;
CREATE CONSTRAINT TRIGGER contact_join_complete
 AFTER INSERT OR UPDATE ON m2.contact_joins DEFERRABLE INITIALLY DEFERRED
 FOR EACH ROW EXECUTE FUNCTION m2.contact_join_complete();
REVOKE ALL ON FUNCTION m2.contact_join_complete() FROM PUBLIC;
REVOKE ALL ON m2.contact_joins FROM PUBLIC;
