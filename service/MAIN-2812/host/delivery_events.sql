-- Offline migration for staging only, on the chat primary after the
-- entry, PIN, edit and private account ledgers. No endpoint or login here.
BEGIN;
CREATE TABLE authority.delivery_expansion(
 environment text NOT NULL CHECK(environment='staging'),
 event_id text NOT NULL, recipients integer NOT NULL CHECK(recipients BETWEEN 0 AND 65536),
 PRIMARY KEY(environment,event_id),
 FOREIGN KEY(environment,event_id) REFERENCES authority.edit_event(environment,event_id)
);
CREATE TABLE authority.delivery_edit(
 environment text NOT NULL CHECK(environment='staging'),
 id text NOT NULL CHECK(id ~ '^ed_[0-9a-f]{48}$'),
 event_id text NOT NULL, ordinal integer NOT NULL CHECK(ordinal>=0),
 ticket_hash bytea NOT NULL CHECK(octet_length(ticket_hash)=32),
 claimed_at timestamptz,
 PRIMARY KEY(environment,id), UNIQUE(environment,event_id,ordinal),
 UNIQUE(environment,event_id,ticket_hash),
 FOREIGN KEY(environment,event_id) REFERENCES authority.delivery_expansion
);
-- Independent of the PIN source transaction. An ambiguous external send
-- can never become eligible just because the consumer lost its commit.
CREATE TABLE authority.delivery_pin_spend(
 environment text NOT NULL CHECK(environment='staging'),
 delivery_id text NOT NULL CHECK(delivery_id ~ '^[0-9a-f]{48}$'),
 committed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(environment,delivery_id)
);
-- No FK to the independently locked PIN delivery. Only a verified caller
-- inside the active pinNoticeTurn may reserve this exact ordinal.
CREATE TABLE authority.delivery_receipt(
 environment text NOT NULL CHECK(environment='staging'),
 purpose text NOT NULL CHECK(purpose IN ('object','call')),
 binding bytea NOT NULL CHECK(octet_length(binding)=32),
 state text NOT NULL DEFAULT 'sending' CHECK(state IN ('sending','accepted','unknown')),
 changed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(environment,purpose,binding)
);
CREATE FUNCTION authority.delivery_once() RETURNS trigger LANGUAGE plpgsql
 SET search_path=pg_catalog AS $once$
BEGIN
 IF TG_TABLE_NAME='delivery_edit' THEN
   IF OLD.claimed_at IS NOT NULL OR NEW.claimed_at IS NULL OR
      (to_jsonb(OLD)-'claimed_at')<>(to_jsonb(NEW)-'claimed_at')
    THEN RAISE EXCEPTION 'invalid edit spend'; END IF;
 ELSIF OLD.state<>'sending' OR NEW.state NOT IN ('accepted','unknown') OR
    (OLD.environment,OLD.purpose,OLD.binding)<>(NEW.environment,NEW.purpose,NEW.binding)
    THEN RAISE EXCEPTION 'invalid handoff'; END IF;
 RETURN NEW;
END
$once$;
CREATE TRIGGER delivery_edit_once BEFORE UPDATE ON authority.delivery_edit
 FOR EACH ROW EXECUTE FUNCTION authority.delivery_once();
CREATE TRIGGER delivery_receipt_once BEFORE UPDATE ON authority.delivery_receipt
 FOR EACH ROW EXECUTE FUNCTION authority.delivery_once();
-- Poll from the sole ContactStream. Every hint is authenticated again at
-- consumption. Wake the stream on new edit_event as well as new hints.
CREATE VIEW authority.delivery_pending WITH (security_barrier=true) AS
 SELECT environment,'device'::text AS kind,id FROM authority.private_pending_dispatch
 WHERE environment='staging'
 UNION ALL SELECT e.environment,'expand',e.event_id FROM authority.edit_event e
 JOIN authority.entry_claim a USING(environment,claim_id)
 WHERE e.environment='staging' AND a.action='changeIdentity' AND a.finalized_at IS NOT NULL AND NOT a.denied
 AND NOT EXISTS(SELECT FROM authority.delivery_expansion x WHERE (x.environment,x.event_id)=(e.environment,e.event_id))
 UNION ALL SELECT environment,'device',id FROM authority.delivery_edit WHERE claimed_at IS NULL
 UNION ALL SELECT d.environment,'pin',d.delivery_id FROM authority.pin_delivery d
 JOIN authority.pin_event e USING(environment,event_id)
 JOIN authority.entry_claim a USING(environment,claim_id)
 WHERE d.environment='staging' AND a.action='unlock' AND a.finalized_at IS NOT NULL AND NOT a.denied
 AND NOT EXISTS(SELECT FROM authority.pin_delivered f WHERE (f.environment,f.delivery_id)=(d.environment,d.delivery_id))
 AND NOT EXISTS(SELECT FROM authority.delivery_pin_spend f WHERE (f.environment,f.delivery_id)=(d.environment,d.delivery_id));
REVOKE ALL ON TABLE authority.delivery_expansion,authority.delivery_edit,authority.delivery_pending,
 authority.delivery_pin_spend,authority.delivery_receipt FROM PUBLIC;
REVOKE ALL ON FUNCTION authority.delivery_once() FROM PUBLIC;
-- Grant the dedicated chat role SELECT, INSERT on the four new tables,
-- UPDATE(claimed_at) on delivery_edit, UPDATE(state,changed_at) on
-- delivery_receipt, SELECT on delivery_pending to the stream reader only.
-- Never grant DELETE or TRUNCATE. Rollback stops and drains the stream,
-- reverts readers and retains all spends and receipts, including sending.
COMMIT;
