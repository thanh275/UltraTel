-- Offline, single staging primary. Install after authority.room, group_rows,
-- base_domain and the N1 receipt ledger, after the empty inventory check.
-- Apply as one owner transaction. The chat role needs SELECT on issued_notice,
-- SELECT/INSERT on notice_seen, room_clear and private_read, and UPDATE only
-- on private_read.retired_at. The cleanup role needs SELECT on room_clear and
-- m2.operations plus UPDATE only on room_clear.delivered_at. No runtime DDL.
-- The chat role reads this view only, never the N1 tables, D1 payload or keys.
-- Delivered means independent terminal evidence exists. The reader still
-- authenticates its exact signed event, digest and generation on every read.
CREATE VIEW authority.issued_notice WITH (security_barrier=true) AS
 SELECT i.environment,i.id,i.recipient,i.generation,i.reference,i.payload_sha,
 i.topic,i.target,i.revision,i.created,i.staged,o.payload->>'kind' AS kind,
 f.signed_at,f.signature
 FROM n1.inbox i JOIN n1.final_notice f USING(environment,id,recipient,generation)
 JOIN d1.outbox o ON (o.id,o.recipient,o.generation,o.topic,o.target,o.revision,o.created)=
 (i.id,i.recipient,i.generation,i.topic,i.target,i.revision,i.created)
 JOIN d1.control c ON c.singleton AND c.environment=i.environment AND c.revision>=i.revision
 WHERE o.status='delivered' AND f.outcome='delivered';
CREATE TABLE authority.notice_seen (
 environment text NOT NULL, owner_id text NOT NULL, generation bigint NOT NULL,
 reference text NOT NULL CHECK(reference ~ '^[0-9a-f]{64}$'),
 revision bigint NOT NULL CHECK(revision BETWEEN 1 AND 9007199254740991),
 seen_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(environment,owner_id,generation,reference),
 FOREIGN KEY(environment,owner_id,generation) REFERENCES authority.official
);

-- Sealed locators only. No body content, session, PIN or caller-provided
-- offsets. The runtime can INSERT, SELECT and update retired_at only.
CREATE TABLE authority.private_read (
 environment text NOT NULL, handle text NOT NULL CHECK(handle ~ '^[0-9a-f]{48}$'),
 purpose text NOT NULL CHECK(purpose IN ('inbox','preview','history','search','catalog','official')),
 is_cursor boolean NOT NULL, scope_hash bytea NOT NULL CHECK(octet_length(scope_hash)=32),
 owner_id text NOT NULL, generation bigint NOT NULL, room_id text NOT NULL,
 issued_at timestamptz NOT NULL, until_at timestamptz NOT NULL, retired_at timestamptz,
 sealed bytea NOT NULL CHECK(octet_length(sealed) BETWEEN 33 AND 4194336),
 PRIMARY KEY(environment,handle),
 FOREIGN KEY(environment,owner_id,generation) REFERENCES authority.principal,
 CHECK(isfinite(issued_at) AND isfinite(until_at) AND issued_at<until_at),
 CHECK(retired_at IS NULL OR retired_at>=issued_at),
 CHECK((is_cursor AND purpose IN ('inbox','catalog'))=(room_id='')),
 CHECK((is_cursor AND purpose<>'preview') OR (NOT is_cursor AND purpose<>'official'))
);
CREATE INDEX private_read_subject ON authority.private_read(environment,room_id,owner_id,generation)
 WHERE retired_at IS NULL;
CREATE INDEX private_read_expiry ON authority.private_read(until_at);

-- A clear is a durable tombstone even after invalidation work completes.
-- SQLAtom writes the operation and change rows after StoreClear. The
-- cleanup consumer can update delivered_at once, with no other writes.
CREATE TABLE authority.room_clear (
 environment text NOT NULL, room_id text NOT NULL, revision bigint NOT NULL CHECK(revision BETWEEN 2 AND 9007199254740991),
 through bigint NOT NULL CHECK(through BETWEEN 0 AND 9007199254740991),
 event_id text UNIQUE NOT NULL REFERENCES m2.operations(event_id) DEFERRABLE INITIALLY DEFERRED,
 owner_id text NOT NULL, generation bigint NOT NULL CHECK(generation>0),
 scope_hash bytea NOT NULL CHECK(octet_length(scope_hash)=32),
 device_revision bigint NOT NULL CHECK(device_revision>0),
 visibility text NOT NULL CHECK(visibility IN ('self','all')), drop_row boolean NOT NULL,
 binding text NOT NULL CHECK(binding ~ '^[a-f0-9]{64}$'),
 audience bytea NOT NULL CHECK(octet_length(audience)=32),
 state_hash bytea NOT NULL CHECK(octet_length(state_hash)=32),
 sealed bytea NOT NULL CHECK(octet_length(sealed) BETWEEN 33 AND 4194336),
 accepted_at timestamptz NOT NULL CHECK(isfinite(accepted_at)), delivered_at timestamptz,
 CHECK(delivered_at IS NULL OR (isfinite(delivered_at) AND delivered_at>=accepted_at)),
 PRIMARY KEY(environment,room_id,revision),
 UNIQUE(environment,room_id,revision,through,event_id),
 FOREIGN KEY(environment,room_id) REFERENCES authority.room
);
CREATE INDEX room_clear_pending ON authority.room_clear(environment,accepted_at) WHERE delivered_at IS NULL;
CREATE INDEX room_clear_personal ON authority.room_clear(environment,room_id,owner_id,generation)
 INCLUDE (through,revision) WHERE visibility='self';

-- Keep one durable group floor for joiners. Preserve the action FK for
-- existing G1 clear/departure writes. A C4 clear has its own event and
-- must never impersonate groupAction or manufacture a journal entry.
ALTER TABLE authority.group_clear
 DROP CONSTRAINT group_clear_environment_room_id_revision_fkey,
 ADD COLUMN clear_event text,
 ADD COLUMN action_revision bigint GENERATED ALWAYS AS
  (CASE WHEN clear_event IS NULL THEN revision END) STORED,
 ADD FOREIGN KEY(environment,room_id,action_revision) REFERENCES authority.group_action(environment,room_id,revision)
  DEFERRABLE INITIALLY DEFERRED,
 ADD FOREIGN KEY(environment,room_id,revision,through,clear_event)
  REFERENCES authority.room_clear(environment,room_id,revision,through,event_id) DEFERRABLE INITIALLY DEFERRED;

CREATE FUNCTION authority.check_private_retirement() RETURNS trigger
 LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $$
BEGIN
 IF OLD.retired_at IS NOT NULL OR NEW.retired_at IS NULL OR NEW.retired_at>clock_timestamp()
 OR (to_jsonb(OLD)-'retired_at')<>(to_jsonb(NEW)-'retired_at') THEN
  RAISE EXCEPTION 'invalid private retirement';
 END IF;
 RETURN NEW;
END;
$$;
CREATE TRIGGER retire_private_read BEFORE UPDATE ON authority.private_read
 FOR EACH ROW EXECUTE FUNCTION authority.check_private_retirement();

CREATE FUNCTION authority.check_room_clear() RETURNS trigger
 LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $$
DECLARE
 tid xid := pg_current_xact_id()::xid;
BEGIN
 IF current_setting('transaction_isolation')<>'serializable' OR pg_is_in_recovery() THEN
  RAISE EXCEPTION 'primary writer required';
 END IF;
 IF TG_OP='UPDATE' THEN
  IF OLD.delivered_at IS NOT NULL OR NEW.delivered_at IS NULL OR NEW.delivered_at>clock_timestamp()
   OR (to_jsonb(OLD)-'delivered_at')<>(to_jsonb(NEW)-'delivered_at') THEN
   RAISE EXCEPTION 'invalid clear acknowledgement';
  END IF;
  RETURN NULL;
 END IF;
 IF TG_TABLE_NAME='group_clear' THEN
  IF NEW.clear_event IS NOT NULL AND NOT EXISTS (
   SELECT FROM authority.room_clear w JOIN authority.room r USING(environment,room_id)
   WHERE w.event_id=NEW.clear_event AND w.xmin=tid AND w.visibility='all' AND r.kind='group'
   AND NOT w.drop_row AND w.delivered_at IS NULL) THEN
   RAISE EXCEPTION 'invalid group floor';
  END IF;
  RETURN NULL;
 END IF;
 -- CommitClear marshals exactly these four fields. The room alphabet
 -- contains no escaped JSON characters. Reject a self/all or drop change
 -- even when permission and cleanup metadata agree with one another.
 IF char_length(NEW.room_id) NOT BETWEEN 1 AND 256
 OR NEW.room_id COLLATE "C" !~ '^[A-Za-z0-9_-]+$'
 OR NEW.binding<>encode(sha256(convert_to('{"Room":"'||NEW.room_id||
  '","Version":'||(NEW.revision-1)::text||',"Scope":"'||NEW.visibility||
  '","Drop":'||NEW.drop_row::text||'}','UTF8')),'hex')
 OR NEW.delivered_at IS NOT NULL OR NEW.accepted_at<transaction_timestamp() OR NEW.accepted_at>clock_timestamp()
 OR NOT EXISTS (
  SELECT FROM m2.operations o JOIN authority.room r ON r.environment=NEW.environment AND r.room_id=NEW.room_id
  JOIN authority.device d ON d.environment=r.environment AND d.account_id=o.owner_id AND d.generation=o.generation
  JOIN authority.principal p ON (p.environment,p.account_id,p.generation,p.pin_epoch)=(d.environment,d.account_id,d.generation,d.pin_epoch)
  JOIN d1.accounts a ON a.id=d.account_id AND a.generation=d.generation AND a.epoch=d.issued_epoch
  JOIN d1.control ctl ON ctl.singleton AND ctl.environment=d.environment
  WHERE o.xmin=tid AND r.xmin=tid AND o.event_id=NEW.event_id AND o.kind='clearHistory'
  AND o.owner_id=NEW.owner_id AND o.generation=NEW.generation AND octet_length(o.operation_id) BETWEEN 1 AND 512
  AND o.binding=NEW.binding AND o.subject=NEW.room_id AND o.resource=NEW.room_id AND o.committed_at=NEW.accepted_at
  AND o.revision=NEW.revision AND o.item_seq=NEW.through AND r.revision=NEW.revision AND sha256(r.sealed)=NEW.state_hash
  AND r.head=NEW.through+CASE WHEN r.kind='group' THEN 1 ELSE 0 END
  AND (r.kind<>'group' OR EXISTS(SELECT FROM d1.groups WHERE id=r.room_id AND status='active'))
  AND (r.kind<>'group' OR NEW.visibility='self' OR EXISTS(
    SELECT FROM authority.group_clear g WHERE g.clear_event=NEW.event_id AND g.xmin=tid))
  AND NOT EXISTS(SELECT FROM authority.retired z WHERE (z.environment,z.account_id,z.generation)=(d.environment,d.account_id,d.generation))
  AND a.status='active' AND d.unlocked AND NOT d.remote_locked AND NOT d.revoked
  AND d.valid_until>clock_timestamp() AND d.revision=NEW.device_revision
  AND (d.blocked_until IS NULL OR d.blocked_until<=NEW.accepted_at)
  AND NEW.scope_hash=sha256(convert_to('room-clear-v1:'||
   encode(convert_to(d.environment,'UTF8'),'hex')||':'||encode(convert_to(d.account_id,'UTF8'),'hex')||':'||
   d.generation::text||':'||encode(convert_to(d.device_id,'UTF8'),'hex')||':'||
   d.device_epoch::text||':'||d.pin_epoch::text||':'||encode(d.session_digest,'hex'),'UTF8'))
 ) OR NOT EXISTS (
  SELECT FROM m2.changes ch WHERE ch.source_event=NEW.event_id
  HAVING count(*) FILTER(WHERE ch.owner_id=NEW.owner_id AND ch.generation=NEW.generation)=1
   AND count(*)=count(DISTINCT(ch.owner_id,ch.generation))
   AND (NEW.visibility='all' OR count(*)=1)
   AND bool_and(ch.xmin=tid AND ch.kind='conversation.cleared' AND ch.room=NEW.room_id
    AND ch.subject=NEW.room_id AND ch.revision=NEW.revision AND ch.message_seq=0 AND ch.event_id<>''
    AND ch.owner_id ~ '^[A-Za-z0-9_-]{1,96}$')
   AND NEW.audience=sha256(convert_to(string_agg(ch.owner_id||':'||ch.generation::text,
    ',' ORDER BY ch.owner_id COLLATE "C",ch.generation),'UTF8'))
 ) THEN RAISE EXCEPTION 'missing clear authority'; END IF;
 IF EXISTS (SELECT FROM m2.quota_charges q WHERE q.environment=NEW.environment AND q.room_id=NEW.room_id
   AND q.message_seq<=NEW.through AND (NEW.visibility='all' OR (q.owner_id=NEW.owner_id AND q.generation=NEW.generation)))
 OR EXISTS (SELECT FROM m2.object_refs x WHERE x.room=NEW.room_id AND x.seq<=NEW.through
   AND ((NEW.visibility='all' AND NOT x.revoked) OR EXISTS(
    SELECT FROM m2.object_grants g WHERE g.room=x.room AND g.ref=x.ref AND NOT g.revoked
    AND (NEW.visibility='all' OR (g.owner_id=NEW.owner_id AND g.generation=NEW.generation))) OR EXISTS(
    SELECT FROM m2.object_leases l WHERE l.room=x.room AND l.ref=x.ref
    AND (NEW.visibility='all' OR (l.owner_id=NEW.owner_id AND l.generation=NEW.generation)))))
 THEN RAISE EXCEPTION 'incomplete clear'; END IF;
 RETURN NULL;
END;
$$;
CREATE CONSTRAINT TRIGGER confirm_room_clear AFTER INSERT OR UPDATE ON authority.room_clear
 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION authority.check_room_clear();
CREATE CONSTRAINT TRIGGER confirm_group_floor AFTER INSERT ON authority.group_clear
 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION authority.check_room_clear();
REVOKE ALL ON FUNCTION authority.check_room_clear(), authority.check_private_retirement() FROM PUBLIC;
REVOKE ALL ON authority.room_clear,authority.notice_seen,authority.private_read,authority.issued_notice FROM PUBLIC;
