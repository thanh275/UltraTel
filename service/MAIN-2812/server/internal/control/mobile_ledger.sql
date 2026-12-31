-- Install as one transaction after d1.no_edit, PINJournalDDL, RegistryVaultDDL, ControlRevisionDDL,
-- identity/entry_authority.sql and identity/mobile_rows.sql.
-- Admission already commits its one-use execute nonce before handing out
-- a provider. Never commit a preliminary entry_claim for a mobile PIN.
-- Archive the encrypted Next snapshots before later writes can replace them.
CREATE TABLE authority.mobile_access (
 environment text NOT NULL CHECK (environment='staging'),
 claim_id text NOT NULL,
 verify_claim text NOT NULL CHECK (verify_claim <> claim_id),
 control_revision bigint NOT NULL CHECK (control_revision BETWEEN 2 AND 9007199254740991),
 admitted_at timestamptz NOT NULL CHECK (isfinite(admitted_at)),
 until_at timestamptz NOT NULL CHECK (isfinite(until_at) AND until_at > admitted_at),
 sealed bytea NOT NULL CHECK (octet_length(sealed) BETWEEN 1 AND 131072),
 next_flow bytea NOT NULL CHECK (octet_length(next_flow) BETWEEN 1 AND 131072),
 next_registry bytea NOT NULL CHECK (octet_length(next_registry) BETWEEN 1 AND 4194304),
 PRIMARY KEY (environment,claim_id),
 FOREIGN KEY (environment,claim_id) REFERENCES authority.pin_event(environment,claim_id),
 FOREIGN KEY (environment,verify_claim) REFERENCES authority.mobile_handoff
);
CREATE TRIGGER mobile_access_append_only BEFORE UPDATE OR DELETE OR TRUNCATE
 ON authority.mobile_access FOR EACH STATEMENT EXECUTE FUNCTION d1.no_edit();
CREATE CONSTRAINT TRIGGER mobile_commit_deadline AFTER INSERT ON authority.mobile_access
 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION authority.mobile_commit_guard();
-- Only the matching unlock writer may append the private receipt. It
-- references the original Verify handoff, even for a consumed PIN flow.
CREATE FUNCTION authority.mobile_access_complete() RETURNS trigger
 LANGUAGE plpgsql SET search_path=pg_catalog AS $body$
BEGIN
 IF NOT EXISTS (
   SELECT FROM authority.entry_claim a JOIN authority.control_revision c
    USING(environment,claim_id,action,device,installation,binding,until_at)
   JOIN authority.mobile_handoff h ON h.environment=a.environment AND h.claim_id=NEW.verify_claim
   JOIN authority.entry_claim v ON v.environment=h.environment AND v.claim_id=h.claim_id
   WHERE a.environment=NEW.environment AND a.claim_id=NEW.claim_id
    AND a.action='unlock' AND NOT a.denied AND a.admitted_tx=pg_current_xact_id()
    AND a.reply=c.reply AND c.revision=NEW.control_revision
    AND a.admitted_at<=NEW.admitted_at AND NEW.admitted_at<=a.finalized_at
    AND a.finalized_at<NEW.until_at AND NEW.until_at<=a.until_at
    AND v.action='checkOTP' AND NOT v.denied AND v.device=a.device AND v.installation=a.installation
    AND v.finalized_at<=h.admitted_at AND h.admitted_at<=NEW.admitted_at AND NEW.until_at<=h.until_at
 ) THEN
  RAISE EXCEPTION 'incomplete mobile PIN receipt';
 END IF;
 RETURN NULL;
END;
$body$;
CREATE CONSTRAINT TRIGGER mobile_access_complete AFTER INSERT ON authority.mobile_access
 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION authority.mobile_access_complete();
REVOKE ALL ON FUNCTION authority.mobile_access_complete() FROM PUBLIC;
REVOKE ALL ON TABLE authority.mobile_access FROM PUBLIC;
