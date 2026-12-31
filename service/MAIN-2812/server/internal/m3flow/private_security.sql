-- Offline staging only. Apply on the same primary after private_room.sql,
-- the entry, PIN (including PINFailureDDL) and edit ledgers, host/push.sql and host/delivery_events.sql.
-- Install with writers drained, then switch journal and readers together.
-- Never backfill by guessing recipients from today's registry.
BEGIN;

-- Only the two owner functions below can insert. A PIN ordinal comes from
-- the original journal. Edit ordinals bind the complete locked projection
-- before expansion. No payload, session or target details.
CREATE TABLE authority.security_issue (
 environment text NOT NULL CHECK(environment='staging'),
 event_id text NOT NULL CHECK(event_id ~ '^[0-9a-f]{48}$'),
 claim_id text NOT NULL, ordinal integer NOT NULL CHECK(ordinal>=0),
 recipient text NOT NULL, generation bigint NOT NULL,
 issued_epoch bigint NOT NULL CHECK(issued_epoch>0),
 room_id text NOT NULL, kind text NOT NULL,
 delivery_id text, ticket_hash bytea, scope_hash bytea NOT NULL CHECK(octet_length(scope_hash)=32),
 PRIMARY KEY(environment,event_id,ordinal), UNIQUE(environment,event_id,scope_hash),
 UNIQUE(environment,delivery_id), UNIQUE(environment,event_id,ticket_hash),
 FOREIGN KEY(environment,claim_id) REFERENCES authority.entry_claim,
 FOREIGN KEY(environment,delivery_id) REFERENCES authority.pin_delivery,
 FOREIGN KEY(environment,recipient,generation) REFERENCES authority.official,
 CHECK((kind='identity_changed' AND delivery_id IS NULL AND ticket_hash IS NULL)
    OR (kind IN ('wrong_pin','new_device') AND delivery_id IS NOT NULL
        AND ticket_hash IS NOT NULL AND octet_length(ticket_hash)=32))
);
CREATE INDEX security_by_owner ON authority.security_issue(environment,recipient,generation,room_id,issued_epoch);
REVOKE ALL ON authority.security_issue FROM PUBLIC;

-- Same framing as mutationScope. The issuer and reader compute it
-- independently from the original and freshly authorized device, respectively.
CREATE FUNCTION authority.security_scope(text,text,bigint,text,bigint,bigint,bytea)
 RETURNS bytea LANGUAGE sql IMMUTABLE STRICT SET search_path=pg_catalog AS $scope$
 SELECT sha256(convert_to('message-scope-v1:' ||
    encode(convert_to($1,'UTF8'),'hex')||':'||encode(convert_to($2,'UTF8'),'hex')||':'||
    $3::text||':'||encode(convert_to($4,'UTF8'),'hex')||':'||
    $5::text||':'||$6::text||':'||encode($7,'hex'),'UTF8'))
$scope$;
REVOKE ALL ON FUNCTION authority.security_scope(text,text,bigint,text,bigint,bigint,bytea) FROM PUBLIC;

-- The journal passes hashes only, after it has checked the exact sealed
-- envelope against the validated registry. An old delivery cannot be bound
-- again, even by a journal writer. Delivery rechecks the original sealed
-- ticket and the host independently spends the same ticket and event.
-- Do not condition a penalty on the validity of a sibling's session.
-- Stale recipients can never obtain the two required terminal receipts.
CREATE FUNCTION authority.bind_security_pin(
 env text, evt text, delivery text, pos integer, category text, owner_id text,
 gen bigint, dev text, device_epoch_no bigint, pin_epoch_no bigint, session_hash bytea, ticket bytea
) RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $bind$
BEGIN
 INSERT INTO authority.security_issue
 (environment,event_id,claim_id,ordinal,recipient,generation,issued_epoch,room_id,kind,delivery_id,ticket_hash,scope_hash)
 SELECT p.environment,p.event_id,p.claim_id,f.ordinal,u.id,u.generation,u.epoch,
        s.room_id,category,f.delivery_id,ticket,authority.security_scope(env,owner_id,gen,dev,device_epoch_no,pin_epoch_no,session_hash)
 FROM authority.pin_delivery f JOIN authority.pin_event p USING(environment,event_id)
 JOIN authority.entry_claim a ON (a.environment,a.claim_id)=(p.environment,p.claim_id)
 JOIN authority.spent_pin b ON (b.environment,b.claim_id)=(a.environment,a.claim_id)
 JOIN authority.registry v ON (v.environment,v.account_id,v.generation)=(env,owner_id,gen)
 JOIN authority.principal m ON (m.environment,m.account_id,m.generation,m.pin_epoch)=(env,owner_id,gen,pin_epoch_no)
 JOIN d1.accounts u ON (u.id,u.generation)=(owner_id,gen)
 JOIN authority.official s ON (s.environment,s.account_id,s.generation)=(env,owner_id,gen)
 WHERE env='staging' AND p.environment=env AND p.event_id=evt AND f.delivery_id=delivery AND f.ordinal=pos
 AND f.xmin=pg_current_xact_id()::xid AND p.xmin=pg_current_xact_id()::xid
 AND a.admitted_tx=pg_current_xact_id() AND a.action='unlock' AND a.finalized_at IS NULL
 AND a.until_at>clock_timestamp() AND a.device<>dev AND category IN ('new_device','wrong_pin')
 AND b.xmin=pg_current_xact_id()::xid AND v.xmin=pg_current_xact_id()::xid
 AND device_epoch_no>0 AND octet_length(session_hash)=32 AND u.status='active' AND s.active
 AND (category='wrong_pin')=EXISTS (
  SELECT FROM authority.applied_pin_failure z WHERE (z.environment,z.claim_id)=(a.environment,a.claim_id)
  AND (z.account_id,z.generation,z.pin_epoch,z.device)=(owner_id,gen,pin_epoch_no,a.device)
  AND z.xmin=pg_current_xact_id()::xid AND z.target_version=v.version
  AND (z.failures IN (1,2,5,10) OR z.failures>=15))
 AND current_setting('transaction_isolation')='serializable' AND NOT pg_is_in_recovery()
 FOR SHARE OF s;
 RETURN FOUND;
END;
$bind$;
REVOKE ALL ON FUNCTION authority.bind_security_pin(text,text,text,integer,text,text,bigint,text,bigint,bigint,bytea,bytea) FROM PUBLIC;

-- A journal writer cannot omit an ordinal or turn a control-only result
-- into a notice. Only inspect the state tag of the finalized internal
-- reply here. Neither the tag nor any other reply field enters the view.
CREATE FUNCTION authority.require_security_pin() RETURNS trigger
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $proof$
BEGIN
 IF NOT EXISTS (
  SELECT FROM authority.security_issue i
  JOIN authority.pin_event p USING(environment,event_id,claim_id)
  JOIN authority.entry_claim a USING(environment,claim_id)
  WHERE (i.environment,i.event_id,i.ordinal,i.delivery_id)=
        (NEW.environment,NEW.event_id,NEW.ordinal,NEW.delivery_id)
  AND i.xmin=pg_current_xact_id()::xid AND a.admitted_tx=pg_current_xact_id()
  AND a.action='unlock' AND a.finalized_at IS NOT NULL AND NOT a.denied
  AND CASE i.kind
   WHEN 'new_device' THEN (convert_from(a.reply,'UTF8')::jsonb->>'state')='open'
   WHEN 'wrong_pin' THEN (convert_from(a.reply,'UTF8')::jsonb->>'state') IN ('wrong','timed')
   ELSE false END
 ) THEN RAISE EXCEPTION 'missing PIN recipient binding'; END IF;
 RETURN NULL;
END;
$proof$;
REVOKE ALL ON FUNCTION authority.require_security_pin() FROM PUBLIC;
CREATE CONSTRAINT TRIGGER require_security_pin AFTER INSERT ON authority.pin_delivery
 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION authority.require_security_pin();

-- The edit grant has already been CASed by this exact transaction. Its
-- deferred checks authenticate the challenge and original purpose through
-- commit. A PIN rotation is a control refresh only, never a notice.
CREATE FUNCTION authority.bind_security_edit() RETURNS trigger
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $bind$
DECLARE g record; seat text;
BEGIN
 SELECT h.account_id,h.generation,h.account_epoch,h.pin_epoch,h.device,o.issue_purpose INTO STRICT g
 FROM authority.edit_grant h JOIN authority.entry_claim o
  ON (o.environment,o.claim_id)=(h.environment,h.origin_claim)
 JOIN authority.entry_claim a ON (a.environment,a.claim_id)=(h.environment,h.claim_id)
 WHERE h.environment=NEW.environment AND h.claim_id=NEW.claim_id AND h.stage='committed'
 AND h.xmin=pg_current_xact_id()::xid AND a.admitted_tx=pg_current_xact_id()
 AND a.action='changeIdentity' AND a.finalized_at IS NULL AND a.device=h.device
 AND o.action='beginEdit' AND o.issue_flow=h.flow_id AND o.finalized_at IS NOT NULL AND NOT o.denied
 AND current_setting('transaction_isolation')='serializable' AND NOT pg_is_in_recovery();
 IF g.issue_purpose IN ('change_phone','change_email') THEN
  SELECT s.room_id INTO STRICT seat FROM authority.official s
  WHERE (s.environment,s.account_id,s.generation)=(NEW.environment,g.account_id,g.generation)
  AND s.active FOR SHARE OF s;
  -- SaveIdentity's editProjection has locked and compared the entire device
  -- set to the authenticated registry. Match editTurn.notice's byte order
  -- and exclusions exactly. An empty original recipient set is legitimate.
  INSERT INTO authority.security_issue
  (environment,event_id,claim_id,ordinal,recipient,generation,issued_epoch,room_id,kind,scope_hash)
  SELECT NEW.environment,NEW.event_id,NEW.claim_id,
   (row_number() OVER (ORDER BY d.device_id COLLATE "C")-1)::integer,
   g.account_id,g.generation,g.account_epoch,seat,'identity_changed',
   authority.security_scope(d.environment,d.account_id,d.generation,d.device_id,d.device_epoch,d.pin_epoch,d.session_digest)
  FROM authority.device d
  WHERE (d.environment,d.account_id,d.generation,d.issued_epoch,d.pin_epoch)=
        (NEW.environment,g.account_id,g.generation,g.account_epoch,g.pin_epoch)
  AND d.device_id<>g.device AND NOT d.revoked AND NOT d.remote_locked AND d.session_digest IS NOT NULL;
 END IF;
 RETURN NULL;
END;
$bind$;
REVOKE ALL ON FUNCTION authority.bind_security_edit() FROM PUBLIC;
CREATE TRIGGER bind_security_edit AFTER INSERT ON authority.edit_event
 FOR EACH ROW EXECUTE FUNCTION authority.bind_security_edit();

-- claimWake and finishWake are separate transactions. Device writes may
-- only move from a fresh sending reservation to one terminal result. The
-- independent alert path keeps its original pending/claim lifecycle.
CREATE FUNCTION authority.security_wake_once() RETURNS trigger
 LANGUAGE plpgsql SET search_path=pg_catalog AS $once$
BEGIN
 IF TG_OP='INSERT' THEN
  IF NEW.purpose='device' AND (NEW.state<>'sending' OR NEW.revision<>0)
  THEN RAISE EXCEPTION 'invalid device reservation'; END IF;
 ELSIF OLD.purpose='device' OR NEW.purpose='device' THEN
  IF OLD.purpose<>'device' OR OLD.state<>'sending' OR OLD.revision<>0
  OR NEW.state NOT IN ('accepted','invalid','unknown','dropped')
  OR NOT isfinite(NEW.changed_at) OR NEW.changed_at<OLD.staged_at
  OR (to_jsonb(OLD)-'state'-'changed_at')<>(to_jsonb(NEW)-'state'-'changed_at')
  THEN RAISE EXCEPTION 'invalid device outcome'; END IF;
 END IF;
 RETURN NEW;
END;
$once$;
REVOKE ALL ON FUNCTION authority.security_wake_once() FROM PUBLIC;
CREATE TRIGGER security_wake_once BEFORE INSERT OR UPDATE ON m2.push_delivery
 FOR EACH ROW EXECUTE FUNCTION authority.security_wake_once();

-- Delivery workers reserve before sending. The PIN marker and its
-- completion must be in one transaction. Edit claims already have the
-- delivery_once update guard, but cannot be inserted pre-claimed either.
CREATE FUNCTION authority.security_dispatch_once() RETURNS trigger
 LANGUAGE plpgsql SET search_path=pg_catalog AS $once$
BEGIN
 IF TG_TABLE_NAME='delivery_edit' THEN
  IF NEW.claimed_at IS NOT NULL THEN RAISE EXCEPTION 'invalid edit reservation'; END IF;
 ELSIF TG_OP='INSERT' THEN
  IF NEW.delivered_at IS NOT NULL THEN RAISE EXCEPTION 'invalid PIN reservation'; END IF;
 ELSIF OLD.delivered_at IS NOT NULL OR NOT EXISTS (
  SELECT FROM authority.pin_delivered f WHERE (f.environment,f.delivery_id)=(OLD.environment,OLD.delivery_id)
  AND f.xmin=pg_current_xact_id()::xid AND f.delivered_at IS NULL)
  OR NEW.delivered_at IS NULL OR NOT isfinite(NEW.delivered_at) OR NEW.delivered_at>clock_timestamp()
  OR (NEW.environment,NEW.delivery_id)<>(OLD.environment,OLD.delivery_id)
 THEN RAISE EXCEPTION 'invalid PIN completion'; END IF;
 RETURN NEW;
END;
$once$;
REVOKE ALL ON FUNCTION authority.security_dispatch_once() FROM PUBLIC;
CREATE TRIGGER security_edit_reserve BEFORE INSERT ON authority.delivery_edit
 FOR EACH ROW EXECUTE FUNCTION authority.security_dispatch_once();
CREATE TRIGGER security_pin_reserve BEFORE INSERT OR UPDATE ON authority.pin_delivered
 FOR EACH ROW EXECUTE FUNCTION authority.security_dispatch_once();

-- Only accepted device handoffs qualify. A claim, spend, attempted wake,
-- random ID, unfinalized edit, generic alert or ambiguous result is never
-- sufficient. Provider acceptance does not imply that a human read it.
CREATE VIEW authority.issued_security WITH (security_barrier=true) AS
 WITH receipt AS (
  SELECT i.environment,i.event_id,i.claim_id,i.recipient,i.generation,i.issued_epoch,i.room_id,
         i.kind,i.scope_hash,i.ticket_hash,b.committed_at AS reserved,f.delivered_at AS finished,'p_'||i.event_id AS id
  FROM authority.security_issue i JOIN authority.pin_event e USING(environment,event_id,claim_id)
  JOIN authority.pin_delivery d USING(environment,event_id,delivery_id,ordinal)
  JOIN authority.pin_delivered f USING(environment,delivery_id)
  JOIN authority.delivery_pin_spend b USING(environment,delivery_id)
  WHERE i.kind IN ('wrong_pin','new_device') AND f.delivered_at IS NOT NULL AND isfinite(f.delivered_at)
  UNION ALL
  SELECT i.environment,i.event_id,i.claim_id,i.recipient,i.generation,i.issued_epoch,i.room_id,
         i.kind,i.scope_hash,d.ticket_hash,d.claimed_at,NULL::timestamptz,'e_'||i.event_id
  FROM authority.security_issue i JOIN authority.edit_event e USING(environment,event_id,claim_id)
  JOIN authority.edit_grant h USING(environment,claim_id)
  JOIN authority.delivery_expansion x USING(environment,event_id)
  JOIN authority.delivery_edit d USING(environment,event_id,ordinal)
  WHERE i.kind='identity_changed' AND h.stage='committed' AND d.ordinal<x.recipients AND d.claimed_at IS NOT NULL
  AND (h.account_id,h.generation,h.account_epoch)=(i.recipient,i.generation,i.issued_epoch)
 )
 SELECT r.environment,r.id,r.recipient,r.generation,r.issued_epoch,r.room_id,r.scope_hash,r.ticket_hash,r.kind,
        n.policy_revision AS revision,a.finalized_at AS created,coalesce(r.finished,w.changed_at) AS staged,
        encode(sha256(convert_to('authority.security.v1:'||r.environment||':'||r.id||':'||
          encode(convert_to(r.recipient,'UTF8'),'hex')||':'||r.generation||':'||r.issued_epoch||':'||
          encode(convert_to(r.room_id,'UTF8'),'hex')||':'||n.policy_revision||':'||r.kind||':'||
          encode(r.ticket_hash,'hex'),'UTF8')),'hex') AS reference
 FROM receipt r JOIN authority.entry_claim a USING(environment,claim_id)
 JOIN authority.entry_nonce n USING(environment,claim_id)
 JOIN d1.control c ON c.singleton AND c.environment=r.environment AND c.revision>=n.policy_revision
 JOIN m2.push_delivery w ON w.environment=r.environment AND w.ticket_digest=r.ticket_hash
  AND w.event_digest=sha256(convert_to(r.event_id,'UTF8'))
 WHERE n.mode='execute' AND n.revoked_at IS NULL AND NOT a.denied AND a.finalized_at IS NOT NULL
 AND n.consumed_at<=a.admitted_at AND n.valid_until=a.until_at
 AND (n.action,n.device,n.installation,n.binding)=(a.action,a.device,a.installation,a.binding)
 AND ((a.action='unlock' AND r.kind IN ('new_device','wrong_pin') AND r.finished>=w.changed_at)
   OR (a.action='changeIdentity' AND r.kind='identity_changed' AND r.finished IS NULL))
 AND w.purpose='device' AND w.revision=0 AND w.state='accepted' AND isfinite(w.changed_at)
 AND a.finalized_at<=r.reserved AND r.reserved<=w.staged_at AND w.staged_at<=w.changed_at;
REVOKE ALL ON authority.issued_security FROM PUBLIC;
-- Grant EXECUTE on bind_security_pin only to the PIN journal writer.
-- Grant SELECT on issued_security only to the chat reader. Use a non-login
-- owner with fixed search_path and the minimum underlying view/lock rights.
-- No role may rewrite or delete issued events, spends or terminal receipts.
-- On rollback drain writers, revert readers, retain every receipt and spend.
COMMIT;
