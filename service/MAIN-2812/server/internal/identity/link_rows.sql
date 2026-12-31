-- Install offline after EntryClaimDDL, FlowVaultDDL. Preserve existing
-- claim rows and their key space when extending the action allowlist.
ALTER TABLE authority.entry_claim
 DROP CONSTRAINT entry_claim_action_check,
 ADD CONSTRAINT entry_claim_action_check CHECK (action IN
 ('startAuth','cancelAuth','sendOTP','checkOTP','refreshLocked','unlock',
 'createQR','approveQR','claimQR','beginEdit','changeIdentity'));

CREATE TABLE authority.link_request (
 environment text NOT NULL,
 flow_id text NOT NULL CHECK (flow_id ~ '^[A-Za-z0-9_-]{1,96}$'),
 version smallint NOT NULL,
 state text NOT NULL,
 until_at timestamptz NOT NULL CHECK (isfinite(until_at)),
 sealed bytea NOT NULL CHECK (octet_length(sealed) BETWEEN 1 AND 131072),
 claim_id text NOT NULL,
 PRIMARY KEY(environment,flow_id),
 UNIQUE(environment,claim_id),
 FOREIGN KEY(environment,claim_id) REFERENCES authority.entry_claim,
 CHECK ((version=1 AND state='created') OR
        (version=2 AND state IN ('approved','rejected')) OR
        (version=3 AND state='claimed'))
);

-- Reserve a unique flow identity before a QR can become a PIN flow.
-- Every ordinary flow also takes a reservation, even on concurrent inserts.
CREATE TABLE authority.flow_origin (
 environment text NOT NULL, flow_id text NOT NULL, qr boolean NOT NULL,
 PRIMARY KEY(environment,flow_id)
);
-- Preserve existing flows in place. The QR guard rejects their IDs.

CREATE FUNCTION authority.reserve_origin() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
 IF TG_TABLE_NAME='link_request' THEN
  IF EXISTS (SELECT FROM authority.entry_flow f WHERE f.environment=NEW.environment AND f.flow_id=NEW.flow_id) THEN
   RAISE EXCEPTION 'flow reference unavailable';
  END IF;
  INSERT INTO authority.flow_origin VALUES (NEW.environment,NEW.flow_id,true);
 ELSE
  INSERT INTO authority.flow_origin VALUES (NEW.environment,NEW.flow_id,false)
   ON CONFLICT DO NOTHING;
  IF NOT FOUND AND NOT EXISTS (SELECT FROM authority.link_request q
     JOIN authority.flow_origin o USING(environment,flow_id)
     WHERE q.environment=NEW.environment AND q.flow_id=NEW.flow_id AND o.qr
     AND q.state='claimed' AND q.until_at>clock_timestamp()) THEN
   RAISE EXCEPTION 'flow reference unavailable';
  END IF;
 END IF;
 RETURN NEW;
END;
$$;
CREATE TRIGGER reserve_qr BEFORE INSERT ON authority.link_request
 FOR EACH ROW EXECUTE FUNCTION authority.reserve_origin();
CREATE TRIGGER reserve_flow BEFORE INSERT ON authority.entry_flow
 FOR EACH ROW EXECUTE FUNCTION authority.reserve_origin();
REVOKE ALL ON TABLE authority.link_request,authority.flow_origin FROM PUBLIC;
REVOKE ALL ON FUNCTION authority.reserve_origin() FROM PUBLIC;
