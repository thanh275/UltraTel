-- PostgreSQL, OFFLINE staging migration only. Install after D1, authority
-- (person, registry, device, known_installation), registration uniqueness and M2 alert_targets.
-- Keep all writers on one primary. The installer owns the objects. No
-- request may run this script. Preflight existing active media links and
-- unexpired username holds from the protected migration source before use.
BEGIN;
DO $preflight$
BEGIN
 IF pg_is_in_recovery() OR NOT EXISTS (SELECT FROM d1.control WHERE singleton AND environment='staging')
    OR to_regclass('d1.registration_live_username') IS NULL
    OR to_regclass('authority.known_installation') IS NULL OR to_regclass('m2.alert_targets') IS NULL THEN
   RAISE EXCEPTION 'wrong account migration scope';
 END IF;
END;
$preflight$;

-- Opaque, unguessable references. The target is sealed with the handle,
-- session and account generation as associated data. Never store the handle.
CREATE TABLE authority.private_reference (
 environment text NOT NULL CHECK(environment='staging'),
 handle_hash bytea NOT NULL CHECK(octet_length(handle_hash)=32),
 account_id text NOT NULL, generation bigint NOT NULL CHECK(generation>0),
 ticket_hash bytea NOT NULL CHECK(octet_length(ticket_hash)=32),
 session_hash bytea NOT NULL CHECK(octet_length(session_hash)=32),
 sealed bytea NOT NULL CHECK(octet_length(sealed) BETWEEN 33 AND 2048),
 PRIMARY KEY(environment,handle_hash)
);
CREATE INDEX private_reference_session ON authority.private_reference(environment,session_hash);

CREATE TABLE authority.private_name (
 environment text NOT NULL CHECK(environment='staging'),
 username text COLLATE "C" NOT NULL CHECK(username ~ '^[a-z][a-z0-9_]{4,31}$'),
 account_id text NOT NULL, generation bigint NOT NULL CHECK(generation>0),
 until_at timestamptz NOT NULL CHECK(isfinite(until_at)),
 PRIMARY KEY(environment,username)
);
-- Guard every claimant, including signup and reactivation. The existing
-- unique index also protects names held by currently locked accounts.
-- AFTER the unique live-name check, contend on the reservation's own
-- unique key. EXISTS or a lock on an absent row would allow a competing
-- signup to continue with its snapshot from before the rename committed.
-- A conflict may abort a serializable writer. It must never skip the guard.
CREATE FUNCTION authority.private_name_guard() RETURNS trigger LANGUAGE plpgsql
 SECURITY DEFINER SET search_path=pg_catalog AS $guard$
DECLARE wanted text;
BEGIN
 IF TG_RELID <> 'd1.accounts'::regclass OR TG_WHEN <> 'AFTER' OR TG_OP NOT IN ('INSERT','UPDATE')
 THEN RAISE EXCEPTION 'invalid name boundary'; END IF;
 IF NEW.status = 'terminated' THEN RETURN NEW; END IF;
 wanted := lower(NEW.username COLLATE "C");
 INSERT INTO authority.private_name AS held(environment,username,account_id,generation,until_at)
 VALUES('staging',wanted,NEW.id,NEW.generation,clock_timestamp())
 ON CONFLICT(environment,username) DO UPDATE
 SET account_id=EXCLUDED.account_id,generation=EXCLUDED.generation,until_at=EXCLUDED.until_at
 WHERE (held.account_id,held.generation)=(EXCLUDED.account_id,EXCLUDED.generation)
    OR held.until_at<=clock_timestamp();
 IF NOT FOUND THEN RAISE EXCEPTION 'reserved name'; END IF;
 -- The live username index now owns the key. Remove only our own transient
 -- reservation. A concurrent old-name reservation serializes on the same key.
 DELETE FROM authority.private_name
 WHERE environment='staging' AND username=wanted AND (account_id,generation)=(NEW.id,NEW.generation);
 IF NOT FOUND THEN RAISE EXCEPTION 'missing reserved name'; END IF;
 RETURN NEW;
END;
$guard$;
CREATE TRIGGER private_name_boundary AFTER INSERT OR UPDATE OF username,generation,status
 ON d1.accounts FOR EACH ROW EXECUTE FUNCTION authority.private_name_guard();

-- One protected intent per serializable transaction. The grant mode (1
-- direct, 2 HTTP, 3 identical) is constrained against the actual M2 command.
CREATE TABLE authority.private_edit (
 environment text NOT NULL CHECK(environment='staging'),
 turn xid8 NOT NULL DEFAULT pg_current_xact_id(),
 account_id text NOT NULL, generation bigint NOT NULL CHECK(generation>0),
 device_id text NOT NULL, device_epoch bigint NOT NULL CHECK(device_epoch>0),
 ticket_hash bytea NOT NULL CHECK(octet_length(ticket_hash)=32),
 observed timestamptz NOT NULL CHECK(isfinite(observed)),
 family text NOT NULL CHECK(family IN ('profile','privacy','settings')),
 locked bigint NOT NULL CHECK(locked>0), revision bigint NOT NULL CHECK(revision>0),
 sealed bytea NOT NULL CHECK(octet_length(sealed) BETWEEN 33 AND 4194336),
 mode smallint CHECK(mode BETWEEN 1 AND 3),
 PRIMARY KEY(environment,turn), UNIQUE(environment,account_id,generation,locked)
);

-- Proof IDs are issued by the independent protected object authority.
-- Deleting an active link never deletes the object or its other references.
CREATE TABLE authority.private_asset_use (
 environment text NOT NULL CHECK(environment='staging'),
 proof bytea NOT NULL CHECK(octet_length(proof)=32),
 turn xid8 NOT NULL DEFAULT pg_current_xact_id(),
 purpose text NOT NULL CHECK(purpose IN ('avatar','wallpaper')),
 asset_hash bytea NOT NULL CHECK(octet_length(asset_hash)=32),
 until_at timestamptz NOT NULL CHECK(isfinite(until_at)),
 PRIMARY KEY(environment,proof), UNIQUE(environment,turn),
 FOREIGN KEY(environment,turn) REFERENCES authority.private_edit
);
CREATE TABLE authority.private_asset_link (
 environment text NOT NULL CHECK(environment='staging'),
 account_id text NOT NULL, generation bigint NOT NULL CHECK(generation>0),
 purpose text NOT NULL CHECK(purpose IN ('avatar','wallpaper')),
 asset_hash bytea NOT NULL CHECK(octet_length(asset_hash)=32),
 PRIMARY KEY(environment,account_id,generation,purpose)
);

-- Each receipt is also an owner-only invalidation fence. Consumers of
-- derived messaging/call/invite/profile/read caches compare the locked
-- person revision for BOTH participants before use. No peer notifications.
CREATE TABLE authority.private_receipt (
 environment text NOT NULL CHECK(environment='staging'),
 turn xid8 NOT NULL, event_id text NOT NULL REFERENCES m2.operations(event_id),
 PRIMARY KEY(environment,turn), UNIQUE(event_id),
 FOREIGN KEY(environment,turn) REFERENCES authority.private_edit
);
CREATE FUNCTION authority.private_edit_finish() RETURNS trigger LANGUAGE plpgsql
 SET search_path=pg_catalog AS $finish$
DECLARE final_event text;
BEGIN
 SELECT o.event_id INTO STRICT final_event
 FROM authority.private_edit e
 JOIN authority.person p USING(environment,account_id,generation)
 JOIN authority.device d USING(environment,account_id,generation,device_id,device_epoch)
 JOIN m2.operations o ON (o.owner_id,o.generation)=(e.account_id,e.generation)
 JOIN m2.changes j ON j.source_event=o.event_id AND (j.owner_id,j.generation)=(o.owner_id,o.generation)
 WHERE e.environment=NEW.environment AND e.turn=NEW.turn AND e.turn=pg_current_xact_id()
 AND e.mode IS NOT NULL AND p.revision=e.locked+1 AND p.xmin=e.turn::xid
 AND d.unlocked AND NOT d.revoked AND NOT d.remote_locked AND d.valid_until>clock_timestamp()
 AND o.xmin=e.turn::xid AND j.xmin=e.turn::xid AND o.committed_at=e.observed AND o.revision=e.revision
 AND o.item_seq=0 AND o.resource=e.account_id AND o.subject=e.account_id
 AND j.kind=e.family||'.changed' AND j.subject=e.account_id AND j.revision=e.revision AND j.room=''
 AND ((e.family='privacy' AND o.kind='setPrivacy') OR (e.family='settings' AND o.kind='saveSettings')
 OR (e.family='profile' AND ((o.kind='editProfile' AND e.mode IN (1,3)) OR
 (o.kind='updateProfile' AND e.mode IN (2,3)))))
 AND NOT EXISTS (SELECT FROM authority.private_asset_use a WHERE a.environment=e.environment
   AND a.turn=e.turn AND a.until_at<=clock_timestamp());
 INSERT INTO authority.private_receipt(environment,turn,event_id) VALUES(NEW.environment,NEW.turn,final_event);
 RETURN NULL;
END;
$finish$;
CREATE CONSTRAINT TRIGGER private_edit_complete AFTER INSERT ON authority.private_edit
 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION authority.private_edit_finish();

-- The device turn claims an operation before applying it. Keep one encrypted
-- current projection per owner distinct from the live M2 registrations.
CREATE TABLE authority.private_device_turn (
 environment text NOT NULL CHECK(environment='staging'),
 turn xid8 NOT NULL DEFAULT pg_current_xact_id(),
 account_id text NOT NULL, generation bigint NOT NULL CHECK(generation>0),
 operation_hash bytea NOT NULL CHECK(octet_length(operation_hash)=32),
 device_id text NOT NULL, device_epoch bigint NOT NULL CHECK(device_epoch>0),
 ticket_hash bytea NOT NULL CHECK(octet_length(ticket_hash)=32),
 intent_hash bytea NOT NULL CHECK(octet_length(intent_hash)=32),
 observed timestamptz NOT NULL CHECK(isfinite(observed)),
 locked bigint NOT NULL CHECK(locked>0), projection bigint NOT NULL CHECK(projection>=0),
 events integer CHECK(events>=0), invalidations integer CHECK(invalidations BETWEEN 0 AND events),
 PRIMARY KEY(environment,turn), UNIQUE(environment,account_id,generation,operation_hash),
 UNIQUE(environment,account_id,generation,locked)
);
CREATE TABLE authority.private_target (
 environment text NOT NULL CHECK(environment='staging'),
 account_id text NOT NULL, generation bigint NOT NULL CHECK(generation>0),
 revision bigint NOT NULL CHECK(revision>0),
 sealed bytea NOT NULL CHECK(octet_length(sealed) BETWEEN 33 AND 4194336),
 PRIMARY KEY(environment,account_id,generation)
);
-- Dispatch by immutable (environment,turn,ordinal) after commit only.
-- Every event records the exact registry and per-device fence. Non-rename
-- entries also invalidate the ended ticket for sync, alerts, UI and calls.
CREATE TABLE authority.private_device_event (
 environment text NOT NULL CHECK(environment='staging'), turn xid8 NOT NULL DEFAULT pg_current_xact_id(),
 ordinal integer NOT NULL CHECK(ordinal>=0), device_id text NOT NULL,
 kind text NOT NULL CHECK(kind IN ('renamed','revoked','locked','released')),
 revision bigint NOT NULL CHECK(revision>0), epoch bigint NOT NULL CHECK(epoch>0),
 ended_ticket bytea CHECK(octet_length(ended_ticket)=32),
 CHECK((kind='renamed')=(ended_ticket IS NULL)),
 PRIMARY KEY(environment,turn,ordinal), UNIQUE(environment,turn,device_id),
 FOREIGN KEY(environment,turn) REFERENCES authority.private_device_turn
);
-- One eligible recipient per fence. Never revive a spent or uncertain
-- handoff. The sender still has to authenticate the exact live channel.
CREATE TABLE authority.private_device_dispatch (
 environment text NOT NULL CHECK(environment='staging'),
 turn xid8 NOT NULL DEFAULT pg_current_xact_id(), ordinal integer NOT NULL,
 id text NOT NULL CHECK(id ~ '^pd_[0-9a-f]{48}$'), recipient text NOT NULL,
 ticket_hash bytea NOT NULL CHECK(octet_length(ticket_hash)=32),
 recipient_revision bigint NOT NULL CHECK(recipient_revision>0),
 -- An ineligible fence has no delivery credentials and can never be spent.
 -- Never store a recipient handle, installation identifier or ticket here.
 target_revision bigint CHECK(target_revision>0),
 handle_hash bytea CHECK(octet_length(handle_hash)=32),
 installation_hash bytea CHECK(octet_length(installation_hash)=32),
 issued_epoch bigint CHECK(issued_epoch>0),
 ticket_until timestamptz CHECK(isfinite(ticket_until)),
 CHECK(num_nonnulls(target_revision,handle_hash,installation_hash,issued_epoch,ticket_until) IN (0,5)),
 claimed_at timestamptz CHECK(claimed_at IS NULL OR
   (target_revision IS NOT NULL AND isfinite(claimed_at) AND claimed_at<ticket_until)),
 PRIMARY KEY(environment,id), UNIQUE(environment,turn,ordinal,recipient),
 FOREIGN KEY(environment,turn,ordinal) REFERENCES authority.private_device_event
);
CREATE FUNCTION authority.private_device_finish() RETURNS trigger LANGUAGE plpgsql
 SET search_path=pg_catalog AS $device$
BEGIN
 IF NOT EXISTS (
  SELECT FROM authority.private_device_turn t
  JOIN authority.registry r USING(environment,account_id,generation)
  JOIN authority.private_target s USING(environment,account_id,generation)
  JOIN authority.device d USING(environment,account_id,generation,device_id,device_epoch)
  JOIN d1.accounts a ON (a.id,a.generation)=(t.account_id,t.generation)
  WHERE t.environment=NEW.environment AND t.turn=NEW.turn AND t.turn=pg_current_xact_id()
  AND t.events IS NOT NULL AND t.invalidations IS NOT NULL AND t.locked+1=r.version
  AND r.xmin=t.turn::xid AND s.revision=r.version AND s.xmin=t.turn::xid
  AND a.status='active' AND a.epoch=d.issued_epoch AND d.unlocked AND NOT d.revoked
  AND NOT d.remote_locked AND d.valid_until>clock_timestamp()
  AND a.devices=(SELECT count(*) FROM authority.device x WHERE
    (x.environment,x.account_id,x.generation)=(t.environment,t.account_id,t.generation)
    AND NOT x.revoked AND x.session_digest IS NOT NULL)
  AND NOT EXISTS (
    SELECT FROM authority.private_device_event e
    JOIN authority.device x ON (x.environment,x.account_id,x.generation)=(t.environment,t.account_id,t.generation)
    WHERE e.environment=t.environment AND e.turn=t.turn AND
    ((CASE WHEN e.kind='renamed' THEN x.device_id<>e.device_id AND NOT x.remote_locked
        AND NOT x.revoked AND x.session_digest IS NOT NULL ELSE x.device_id=e.device_id END)
     IS DISTINCT FROM (EXISTS (SELECT FROM authority.private_device_dispatch f
       WHERE f.environment=e.environment AND f.turn=e.turn AND f.ordinal=e.ordinal
       AND f.recipient=x.device_id AND f.recipient_revision=x.revision AND f.claimed_at IS NULL
       AND f.xmin=t.turn::xid)))
  )
  -- A delivery-bearing fence must match the exact original route. A
  -- retired/absent route remains an unspendable audit record. Never make
  -- revocation depend on OS availability or a later delivery deadline.
  AND NOT EXISTS (
    SELECT FROM authority.private_device_dispatch f
    JOIN authority.private_device_event e USING(environment,turn,ordinal)
    LEFT JOIN authority.device x ON (x.environment,x.account_id,x.generation,x.device_id)=
      (t.environment,t.account_id,t.generation,f.recipient)
    LEFT JOIN m2.alert_targets w ON (w.environment,w.ticket_digest)=(f.environment,f.ticket_hash)
    LEFT JOIN authority.known_installation k ON (k.environment,k.account_id,k.generation,k.device_id)=
      (t.environment,t.account_id,t.generation,f.recipient)
    WHERE f.environment=t.environment AND f.turn=t.turn AND
     (f.xmin<>t.turn::xid OR f.claimed_at IS NOT NULL OR x.device_id IS NULL OR
      x.revision<>f.recipient_revision OR e.ordinal>=t.events OR
      (f.target_revision IS NOT NULL AND
       (e.kind NOT IN ('renamed','released') OR x.revoked OR x.remote_locked OR x.session_digest IS NULL
        OR x.issued_epoch<>f.issued_epoch OR x.issued_epoch<>a.epoch OR x.valid_until<>f.ticket_until
        OR f.ticket_until<=t.observed OR x.blocked_until>t.observed
        OR w.revision IS DISTINCT FROM f.target_revision OR w.platform IS DISTINCT FROM x.platform
        OR w.handle='' OR sha256(convert_to(w.handle,'UTF8')) IS DISTINCT FROM f.handle_hash
        OR sha256(convert_to(k.installation,'UTF8')) IS DISTINCT FROM f.installation_hash)))
  )
  AND (t.events,t.invalidations)=(SELECT count(*),count(e.ended_ticket) FROM authority.private_device_event e
    JOIN authority.device x ON (x.environment,x.account_id,x.generation,x.device_id)=(t.environment,t.account_id,t.generation,e.device_id)
    WHERE e.environment=t.environment AND e.turn=t.turn AND e.revision=x.revision AND e.epoch=x.device_epoch
    AND x.xmin=t.turn::xid AND e.xmin=t.turn::xid AND e.ordinal<t.events)
 ) THEN RAISE EXCEPTION 'incomplete device turn'; END IF;
 RETURN NULL;
END;
$device$;
CREATE CONSTRAINT TRIGGER private_device_complete AFTER INSERT ON authority.private_device_turn
 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION authority.private_device_finish();

-- ContactStream.Next scans this ID-only view on the same primary, claims
-- the event with its normal live fence and emits a plain device ChatEvent.
-- Rows are hints only. DeviceNotice locks and verifies all facts again.
CREATE VIEW authority.private_pending_dispatch WITH (security_barrier=true) AS
 SELECT f.environment, f.id
 FROM authority.private_device_dispatch f JOIN authority.private_device_event e USING(environment,turn,ordinal)
 JOIN authority.private_device_turn t USING(environment,turn)
 JOIN d1.accounts a ON (a.id,a.generation)=(t.account_id,t.generation)
 JOIN m2.alert_targets r ON r.ticket_digest=f.ticket_hash AND r.environment=f.environment
 JOIN authority.known_installation k ON (k.environment,k.account_id,k.generation,k.device_id)=
   (t.environment,t.account_id,t.generation,f.recipient)
 JOIN authority.device d ON (d.environment,d.account_id,d.generation,d.device_id)=
   (t.environment,t.account_id,t.generation,f.recipient)
 JOIN authority.device x ON (x.environment,x.account_id,x.generation,x.device_id)=
   (t.environment,t.account_id,t.generation,e.device_id)
 WHERE t.environment='staging' AND f.claimed_at IS NULL AND a.status='active'
 AND f.xmin=t.turn::xid AND e.xmin=t.turn::xid AND t.xmin=t.turn::xid
 AND d.issued_epoch=a.epoch AND d.issued_epoch=f.issued_epoch AND d.valid_until=f.ticket_until
 AND t.observed<=clock_timestamp() AND d.valid_until>clock_timestamp() AND d.valid_until>t.observed
 AND (d.blocked_until IS NULL OR d.blocked_until<=t.observed) AND d.revision=f.recipient_revision
 AND NOT d.remote_locked AND NOT d.revoked AND d.session_digest IS NOT NULL
 AND r.revision=f.target_revision AND r.platform=d.platform AND r.handle<>''
 AND sha256(convert_to(r.handle,'UTF8'))=f.handle_hash
 AND sha256(convert_to(k.installation,'UTF8'))=f.installation_hash
 AND x.revision=e.revision AND x.device_epoch=e.epoch AND NOT x.revoked AND x.issued_epoch=a.epoch
 AND e.ordinal<t.events AND t.invalidations IS NOT NULL AND
 ((e.kind='renamed' AND e.device_id<>f.recipient) OR
  (e.kind='released' AND e.device_id=f.recipient AND NOT d.unlocked));

-- A spent dispatch cannot be resurrected. Even a granted column update
-- cannot alter a sealed edit decision or reopen a completed device turn.
CREATE FUNCTION authority.private_once() RETURNS trigger LANGUAGE plpgsql
 SET search_path=pg_catalog AS $once$
BEGIN
 IF TG_TABLE_NAME='private_device_dispatch' THEN
   IF OLD.claimed_at IS NOT NULL OR NEW.claimed_at IS NULL OR OLD.turn=pg_current_xact_id()
     OR (to_jsonb(NEW)-'claimed_at') IS DISTINCT FROM (to_jsonb(OLD)-'claimed_at')
     OR OLD.target_revision IS NULL OR NEW.claimed_at>=OLD.ticket_until
     THEN RAISE EXCEPTION 'invalid dispatch spend'; END IF;
 ELSIF OLD.turn<>pg_current_xact_id() THEN RAISE EXCEPTION 'invalid private turn';
 ELSIF TG_TABLE_NAME='private_edit' THEN
   IF OLD.mode IS NOT NULL OR NEW.mode IS NULL THEN RAISE EXCEPTION 'invalid edit spend'; END IF;
 ELSIF OLD.events IS NOT NULL OR NEW.events IS NULL OR NEW.invalidations IS NULL THEN
   RAISE EXCEPTION 'invalid device spend';
 END IF;
 RETURN NEW;
END;
$once$;
CREATE TRIGGER private_dispatch_once BEFORE UPDATE ON authority.private_device_dispatch
 FOR EACH ROW EXECUTE FUNCTION authority.private_once();
CREATE TRIGGER private_edit_once BEFORE UPDATE ON authority.private_edit
 FOR EACH ROW EXECUTE FUNCTION authority.private_once();
CREATE TRIGGER private_device_once BEFORE UPDATE ON authority.private_device_turn
 FOR EACH ROW EXECUTE FUNCTION authority.private_once();

REVOKE ALL ON authority.private_reference,authority.private_name,authority.private_edit,
 authority.private_asset_use,authority.private_asset_link,authority.private_receipt,
 authority.private_device_turn,authority.private_target,authority.private_device_event,
 authority.private_device_dispatch,authority.private_pending_dispatch FROM PUBLIC;
REVOKE ALL ON FUNCTION authority.private_name_guard(),authority.private_edit_finish(),
 authority.private_device_finish(),authority.private_once() FROM PUBLIC;
-- Grants by the staging DBA to the separately verified chat role only:
-- SELECT on private_pending_dispatch and SELECT, INSERT on these ten tables.
-- UPDATE only private_name, private_edit(mode),
-- private_device_turn(events,invalidations), private_target,
-- private_device_dispatch(claimed_at). DELETE only private_name
-- and private_asset_link. FOR UPDATE on private_asset_link also needs column
-- UPDATE(asset_hash). Trigger execution requires existing canonical table reads.
-- Keep private_name_guard owned by a dedicated non-login role with only
-- the private_name row privileges. Other D1 writers need no direct access.
-- No TRUNCATE, trigger disablement, object ownership or bypass roles. Restrict
-- the committed event scanner to SELECT on authority.private_pending_dispatch only.
COMMIT;
-- Rollback before activation: ROLLBACK instead of COMMIT. After activation,
-- quiesce writers and revoke those grants. Preserve the receipt/turn evidence,
-- asset links, encrypted references, active holds and name guard. Roll the
-- provider back only to a version enforcing the same holds and fences. Never
-- drop evidence or restore earlier session state to retry ambiguous writes.
