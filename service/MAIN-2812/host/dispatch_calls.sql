-- Offline staging migration after native_rows.sql, room_rows.sql and call_authority.sql.
-- Use the chat/m4 primary only. No backfill: historical outbox rows lack
-- an original device snapshot. Reconcile them separately, never broadcast.
BEGIN;
CREATE TABLE m4.dispatch_target (
 id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY CHECK(id>0),
 environment text NOT NULL CHECK(environment='staging'),
 sequence bigint NOT NULL REFERENCES m4.call_outbox(sequence),
 account_id text NOT NULL,generation bigint NOT NULL CHECK(generation>0),
 device_id text NOT NULL,device_epoch bigint NOT NULL CHECK(device_epoch>0),
 issued_epoch bigint NOT NULL CHECK(issued_epoch>0),pin_epoch bigint NOT NULL CHECK(pin_epoch>0),
 session_digest bytea NOT NULL CHECK(octet_length(session_digest)=32),
 room_version bigint NOT NULL CHECK(room_version>=0),
 -- Hard ceiling from original device and any selected room subscription.
 -- Renewing either source never extends this captured grant.
 original_until timestamptz NOT NULL CHECK(isfinite(original_until)),
 subscription text CHECK(subscription ~ '^[0-9a-f]{64}$'),
 state text NOT NULL DEFAULT 'pending' CHECK(state IN ('pending','quarantined','sending','accepted','unknown')),
 reserved_until timestamptz CHECK(isfinite(reserved_until)),
 binding bytea CHECK(octet_length(binding)=32),
 receipt bytea CHECK(octet_length(receipt)=32),
 changed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 UNIQUE(environment,session_digest,device_epoch,sequence),
 CHECK((state IN ('pending','quarantined'))=(binding IS NULL)),
 CHECK((binding IS NULL)=(reserved_until IS NULL)),
 CHECK(reserved_until IS NULL OR reserved_until<=original_until),
 CHECK((state='accepted')=(receipt IS NOT NULL))
);
CREATE INDEX dispatch_pending_sequence ON m4.dispatch_target(sequence,id) WHERE state='pending';
CREATE TABLE m4.dispatch_cursor(
 environment text NOT NULL CHECK(environment='staging'),
 session_digest bytea NOT NULL CHECK(octet_length(session_digest)=32),
 device_epoch bigint NOT NULL CHECK(device_epoch>0),
 through_sequence bigint NOT NULL CHECK(through_sequence>0),
 PRIMARY KEY(environment,session_digest,device_epoch),
 FOREIGN KEY(environment,session_digest,device_epoch,through_sequence)
 REFERENCES m4.dispatch_target(environment,session_digest,device_epoch,sequence)
);
-- Ring identity also covers call/revision/exact ticket independent of
-- event ID. A failed or ambiguous attempt never releases this marker.
CREATE TABLE m4.dispatch_ring (
 environment text NOT NULL CHECK(environment='staging'),
 ticket_digest bytea NOT NULL CHECK(octet_length(ticket_digest)=32),
 call_id text NOT NULL,revision bigint NOT NULL CHECK(revision>0),
 target bigint NOT NULL UNIQUE REFERENCES m4.dispatch_target(id),
 PRIMARY KEY(environment,ticket_digest,call_id,revision)
);
-- The writer inserts its operation after native state, barriers, ordered
-- notices, event and request. Freeze eligible original sessions right there.
-- A room-wide invitation needs either its own explicit sibling ring or a
-- pre-existing calls subscription. The reader still checks G1 and policy.
CREATE FUNCTION m4.dispatch_capture() RETURNS trigger LANGUAGE plpgsql
 SET search_path=pg_catalog AS $capture$
BEGIN
 IF NOT EXISTS(SELECT FROM d1.control WHERE singleton AND environment='staging')
 THEN RAISE EXCEPTION 'wrong call dispatch environment'; END IF;
 INSERT INTO m4.dispatch_target(environment,sequence,account_id,generation,
 device_id,device_epoch,issued_epoch,pin_epoch,session_digest,room_version,original_until,subscription)
 SELECT d.environment,b.sequence,d.account_id,d.generation,d.device_id,d.device_epoch,
 d.issued_epoch,d.pin_epoch,d.session_digest,COALESCE(r.revision,0),
 LEAST(d.valid_until,subscriber.until_at),
 encode(sha256(convert_to(subscriber.reference,'UTF8')),'hex')
 FROM m4.call_outbox b JOIN m4.call_event e ON e.event=b.event
 JOIN m4.call_request q ON q.event=e.event AND q.proof=e.proof
 LEFT JOIN authority.room r ON r.environment='staging' AND r.room_id=b.room AND r.kind IN ('direct','group')
 CROSS JOIN LATERAL (
    SELECT b.recipient AS account_id,b.generation,NULL::text AS device_id,NULL::text AS reference,NULL::timestamptz AS until_at
      WHERE b.recipient IS NOT NULL
    UNION ALL SELECT DISTINCT i.recipient,i.generation,NULL,NULL,NULL FROM m4.call_outbox i
      WHERE b.kind='room.invited' AND b.recipient IS NULL AND i.event=b.event AND i.xmin=b.xmin
      AND i.call_id=b.call_id AND i.room=b.room AND i.revision=b.revision AND i.kind='call.ringing'
    UNION ALL (SELECT DISTINCT ON(l.account_id,l.generation,l.device_id)
      l.account_id,l.generation,l.device_id,l.reference,l.valid_until FROM authority.lease l
      JOIN authority.device original ON
        (original.environment,original.account_id,original.generation,original.device_id,original.device_epoch,original.issued_epoch)=
        (l.environment,l.account_id,l.generation,l.device_id,l.device_epoch,l.issued_epoch)
      WHERE b.kind='room.invited' AND b.recipient IS NULL AND l.environment='staging'
      AND l.domain='calls' AND l.room_id=b.room AND l.group_id=b.room
      AND l.reference<>'' AND l.revoked_at IS NULL AND isfinite(l.valid_until) AND l.valid_until>clock_timestamp()
      AND l.xmin IS DISTINCT FROM pg_current_xact_id()::xid
      AND NOT EXISTS(SELECT FROM m4.call_outbox i WHERE i.event=b.event AND i.kind='call.ringing'
       AND i.call_id=b.call_id AND i.room=b.room AND i.revision=b.revision
       AND i.recipient=l.account_id AND i.generation=l.generation)
      ORDER BY l.account_id,l.generation,l.device_id,l.valid_until DESC,l.reference)
 ) subscriber
 JOIN authority.device d ON d.environment='staging' AND d.account_id=subscriber.account_id
 AND d.generation=subscriber.generation AND (subscriber.device_id IS NULL OR d.device_id=subscriber.device_id)
 JOIN authority.principal p ON (p.environment,p.account_id,p.generation,p.pin_epoch)=
 (d.environment,d.account_id,d.generation,d.pin_epoch)
 JOIN d1.accounts a ON (a.id,a.generation,a.epoch)=(d.account_id,d.generation,d.issued_epoch)
 WHERE b.event=NEW.event_id AND b.xmin=pg_current_xact_id()::xid AND e.xmin=b.xmin
 AND a.status='active' AND d.session_digest IS NOT NULL
 AND NOT d.revoked AND NOT d.remote_locked AND isfinite(d.valid_until) AND d.valid_until>clock_timestamp()
 ORDER BY b.sequence,d.account_id,d.generation,d.device_id;
 RETURN NEW;
END
$capture$;
-- A consumer cannot manufacture a new recipient after the writer commits.
CREATE FUNCTION m4.dispatch_original() RETURNS trigger LANGUAGE plpgsql
 SET search_path=pg_catalog AS $original$
BEGIN
 -- Direct INSERT must never substitute a different account, session
 -- or room policy. Re-establish the precise signed outbox audience,
 -- including the selected lease and its priority below a sibling ring.
 IF NEW.state<>'pending' OR pg_trigger_depth()<2 OR NOT EXISTS (
   SELECT FROM m4.call_outbox b JOIN m4.call_event e ON e.event=b.event
 JOIN m4.call_request q ON q.event=e.event AND q.proof=e.proof
 LEFT JOIN authority.room r ON r.environment='staging' AND r.room_id=b.room AND r.kind IN ('direct','group')
 CROSS JOIN LATERAL (
    SELECT b.recipient AS account_id,b.generation,NULL::text AS device_id,NULL::text AS reference,NULL::timestamptz AS until_at
      WHERE b.recipient IS NOT NULL
    UNION ALL SELECT DISTINCT i.recipient,i.generation,NULL,NULL,NULL FROM m4.call_outbox i
      WHERE b.kind='room.invited' AND b.recipient IS NULL AND i.event=b.event AND i.xmin=b.xmin
      AND i.call_id=b.call_id AND i.room=b.room AND i.revision=b.revision AND i.kind='call.ringing'
    UNION ALL (SELECT DISTINCT ON(l.account_id,l.generation,l.device_id)
      l.account_id,l.generation,l.device_id,l.reference,l.valid_until FROM authority.lease l
      JOIN authority.device original ON
        (original.environment,original.account_id,original.generation,original.device_id,original.device_epoch,original.issued_epoch)=
        (l.environment,l.account_id,l.generation,l.device_id,l.device_epoch,l.issued_epoch)
      WHERE b.kind='room.invited' AND b.recipient IS NULL AND l.environment='staging'
      AND l.domain='calls' AND l.room_id=b.room AND l.group_id=b.room
      AND l.reference<>'' AND l.revoked_at IS NULL AND isfinite(l.valid_until) AND l.valid_until>clock_timestamp()
      AND l.xmin IS DISTINCT FROM pg_current_xact_id()::xid
      AND NOT EXISTS(SELECT FROM m4.call_outbox i WHERE i.event=b.event AND i.kind='call.ringing'
       AND i.call_id=b.call_id AND i.room=b.room AND i.revision=b.revision
       AND i.recipient=l.account_id AND i.generation=l.generation)
      ORDER BY l.account_id,l.generation,l.device_id,l.valid_until DESC,l.reference)
 ) subscriber
 JOIN authority.device d ON d.environment='staging' AND d.account_id=subscriber.account_id
 AND d.generation=subscriber.generation AND (subscriber.device_id IS NULL OR d.device_id=subscriber.device_id)
 JOIN authority.principal p ON (p.environment,p.account_id,p.generation,p.pin_epoch)=
 (d.environment,d.account_id,d.generation,d.pin_epoch)
 JOIN d1.accounts a ON (a.id,a.generation,a.epoch)=(d.account_id,d.generation,d.issued_epoch)
 JOIN m4.operations o ON o.event_id=e.event AND o.xmin=b.xmin
 WHERE b.sequence=NEW.sequence AND b.xmin=pg_current_xact_id()::xid AND e.xmin=b.xmin
 AND a.status='active' AND d.session_digest IS NOT NULL
 AND NOT d.revoked AND NOT d.remote_locked AND isfinite(d.valid_until) AND d.valid_until>clock_timestamp()
 AND (d.environment,d.account_id,d.generation,d.device_id,d.device_epoch,
     d.issued_epoch,d.pin_epoch,d.session_digest,COALESCE(r.revision,0))
   =(NEW.environment,NEW.account_id,NEW.generation,NEW.device_id,NEW.device_epoch,
     NEW.issued_epoch,NEW.pin_epoch,NEW.session_digest,NEW.room_version)
 AND NEW.original_until=LEAST(d.valid_until,subscriber.until_at)
 AND NEW.original_until>clock_timestamp() AND NEW.changed_at<NEW.original_until
 AND NEW.subscription IS NOT DISTINCT FROM
    encode(sha256(convert_to(subscriber.reference,'UTF8')),'hex'))
 THEN RAISE EXCEPTION 'invalid call subscriber'; END IF;
 RETURN NEW;
END
$original$;
CREATE TRIGGER dispatch_original BEFORE INSERT ON m4.dispatch_target
 FOR EACH ROW EXECUTE FUNCTION m4.dispatch_original();
CREATE TRIGGER dispatch_capture AFTER INSERT ON m4.operations
 FOR EACH ROW EXECUTE FUNCTION m4.dispatch_capture();
-- A sequence identifies a complete immutable notice, not a mutable slot.
-- Keep the event proof, original ordinal, payload, recipient and identity
-- fixed. Existing foreign keys retain the source while a target references
-- it. A reservation or ring cannot be deleted and re-created as pending.
CREATE FUNCTION m4.dispatch_frozen() RETURNS trigger LANGUAGE plpgsql
 SET search_path=pg_catalog AS $frozen$
BEGIN
 RAISE EXCEPTION 'immutable call dispatch history';
END
$frozen$;
CREATE TRIGGER dispatch_frozen_outbox BEFORE UPDATE ON m4.call_outbox
 FOR EACH ROW EXECUTE FUNCTION m4.dispatch_frozen();
CREATE TRIGGER dispatch_frozen_event BEFORE UPDATE ON m4.call_event
 FOR EACH ROW EXECUTE FUNCTION m4.dispatch_frozen();
CREATE TRIGGER dispatch_keep_ring BEFORE UPDATE OR DELETE ON m4.dispatch_ring
 FOR EACH ROW EXECUTE FUNCTION m4.dispatch_frozen();
CREATE TRIGGER dispatch_keep_target BEFORE DELETE ON m4.dispatch_target
 FOR EACH ROW EXECUTE FUNCTION m4.dispatch_frozen();
CREATE TRIGGER dispatch_keep_cursor BEFORE DELETE ON m4.dispatch_cursor
 FOR EACH ROW EXECUTE FUNCTION m4.dispatch_frozen();
CREATE FUNCTION m4.dispatch_once() RETURNS trigger LANGUAGE plpgsql
 SET search_path=pg_catalog AS $guard$
BEGIN
 IF TG_TABLE_NAME='dispatch_cursor' THEN
   IF OLD.through_sequence>=NEW.through_sequence OR
   (OLD.environment,OLD.session_digest,OLD.device_epoch)<>(NEW.environment,NEW.session_digest,NEW.device_epoch)
    THEN RAISE EXCEPTION 'invalid call cursor'; END IF;
 ELSIF NEW.state IN ('sending','accepted') AND
      (NEW.reserved_until>OLD.original_until OR NEW.reserved_until<=clock_timestamp()
       OR NEW.changed_at>=NEW.reserved_until OR NEW.changed_at<OLD.changed_at
       OR NEW.changed_at>clock_timestamp())
    THEN RAISE EXCEPTION 'expired original call';
 ELSIF NOT ((OLD.state='pending' AND NEW.state IN ('sending','quarantined')) OR
   (OLD.state='sending' AND NEW.state IN ('accepted','unknown') AND NEW.binding=OLD.binding AND NEW.reserved_until=OLD.reserved_until))
   OR (to_jsonb(OLD)-ARRAY['state','binding','receipt','changed_at','reserved_until'])<>
      (to_jsonb(NEW)-ARRAY['state','binding','receipt','changed_at','reserved_until'])
    THEN RAISE EXCEPTION 'invalid call spend'; END IF;
 RETURN NEW;
END
$guard$;
CREATE TRIGGER dispatch_target_once BEFORE UPDATE ON m4.dispatch_target
 FOR EACH ROW EXECUTE FUNCTION m4.dispatch_once();
CREATE TRIGGER dispatch_cursor_once BEFORE UPDATE ON m4.dispatch_cursor
 FOR EACH ROW EXECUTE FUNCTION m4.dispatch_once();
-- Only the opaque internal dispatch ID enters ContactStream.Next. Gaps
-- between global sequence numbers are expected. Only this session orders.
CREATE VIEW m4.dispatch_pending WITH (security_barrier=true) AS
 SELECT f.environment,'call-dispatch'::text AS kind,f.id::text AS id
 FROM m4.dispatch_target f WHERE f.state='pending'
 AND NOT EXISTS(SELECT FROM m4.dispatch_target p WHERE
 (p.environment,p.session_digest,p.device_epoch)=(f.environment,f.session_digest,f.device_epoch)
 AND p.sequence<f.sequence AND (p.state='pending' OR p.state='sending' AND p.reserved_until>clock_timestamp()));
REVOKE ALL ON TABLE m4.dispatch_target,m4.dispatch_cursor,m4.dispatch_ring,m4.dispatch_pending FROM PUBLIC;
REVOKE ALL ON FUNCTION m4.dispatch_frozen(),m4.dispatch_once(),m4.dispatch_capture(),m4.dispatch_original() FROM PUBLIC;
REVOKE ALL ON SEQUENCE m4.dispatch_target_id_seq FROM PUBLIC;
-- Writer needs column INSERT on dispatch_target plus identity allocation
-- and projection SELECT. Stream sees dispatch_pending only. Give the chat
-- consumer SELECT on the three ledgers, UPDATE(state,binding,reserved_until,receipt,changed_at)
-- on targets, INSERT on cursors and ring markers and UPDATE(through_sequence)
-- on cursors. No DELETE or TRUNCATE. Roll back by draining, stopping stream
-- and removing only the capture trigger. Preserve all spends and cursors.
COMMIT;
