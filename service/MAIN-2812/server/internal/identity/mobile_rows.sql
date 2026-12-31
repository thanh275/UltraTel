-- Install after EntryClaimDDL, FlowVaultDDL and the OTP schema.
-- Owner-only DDL. Runtime has SELECT and INSERT, never ALTER or TRUNCATE.
CREATE TABLE authority.mobile_mail (
 environment text NOT NULL,
 claim_id text NOT NULL,
 flow_id text NOT NULL,
 flow_version bigint NOT NULL CHECK (flow_version BETWEEN 2 AND 9007199254740991),
 admitted_at timestamptz NOT NULL CHECK (isfinite(admitted_at)),
 until_at timestamptz NOT NULL CHECK (isfinite(until_at) AND until_at > admitted_at),
 sealed bytea NOT NULL CHECK (octet_length(sealed) BETWEEN 1 AND 131072),
 PRIMARY KEY (environment,claim_id),
 UNIQUE (environment,flow_id,flow_version),
 FOREIGN KEY (environment,claim_id) REFERENCES authority.entry_claim,
 FOREIGN KEY (environment,flow_id) REFERENCES authority.entry_flow
);

-- A successful, synchronous acceptance contains only a reference to the
-- immutable verification, never the PIN capability or a transferable token.
CREATE TABLE authority.mobile_handoff (
 environment text NOT NULL,
 claim_id text NOT NULL,
 admitted_at timestamptz NOT NULL CHECK (isfinite(admitted_at)),
 until_at timestamptz NOT NULL CHECK (isfinite(until_at) AND until_at > admitted_at),
 PRIMARY KEY (environment,claim_id),
 FOREIGN KEY (environment,claim_id) REFERENCES authority.mobile_mail
);

CREATE FUNCTION authority.mobile_commit_guard() RETURNS trigger
 LANGUAGE plpgsql SET search_path = pg_catalog AS $$
DECLARE observed timestamptz;
BEGIN
 observed := clock_timestamp();
 IF observed < NEW.admitted_at OR observed >= NEW.until_at OR
    NOT EXISTS (SELECT FROM authority.entry_claim c
     WHERE c.environment=NEW.environment AND c.claim_id=NEW.claim_id
       AND c.admitted_at <= observed AND c.finalized_at IS NOT NULL
       AND c.finalized_at <= observed AND c.until_at > observed) THEN
   RAISE EXCEPTION 'mobile authorization expired';
 END IF;
 RETURN NULL;
END;
$$;

CREATE CONSTRAINT TRIGGER mobile_commit_deadline AFTER INSERT ON authority.mobile_mail
 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION authority.mobile_commit_guard();
CREATE CONSTRAINT TRIGGER mobile_commit_deadline AFTER INSERT ON authority.mobile_handoff
 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION authority.mobile_commit_guard();
REVOKE ALL ON TABLE authority.mobile_mail,authority.mobile_handoff FROM PUBLIC;
REVOKE ALL ON FUNCTION authority.mobile_commit_guard() FROM PUBLIC;
