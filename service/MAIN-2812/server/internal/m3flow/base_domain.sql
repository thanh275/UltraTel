-- Offline, owner-only migration on the same isolated staging primary.
-- Apply after the M2 journal, message rows, reference leases, quota ledger,
-- D1, authority.room, object read tables and object_host.sql. Before enabling
-- writers, reconcile prior preferences, inbox flags and issuer evidence.
-- Leave all PUBLIC rights revoked. Runtime needs SELECT on these tables,
-- INSERT into preferences, flags, action permissions and cleanup, plus
-- UPDATE(revision,sealed) on preferences and flags. Only the protected
-- issuer inserts message_material. Runtime can update sealed, revoked,
-- accepted_at, commit_before, message_id, seq, revision and send_event,
-- and revoke matching m2.reference_leases. The local consumer needs
-- cleanup, permission, D1 control, M2 messages and journal reads.
-- Only it may update delivered_at. No DELETE or DDL here.
CREATE TABLE authority.alert_preferences (
 environment text NOT NULL, owner_id text NOT NULL CHECK(owner_id<>''),
 generation bigint NOT NULL CHECK(generation>0),
 revision bigint NOT NULL CHECK(revision BETWEEN 1 AND 9007199254740991),
 sealed bytea NOT NULL CHECK(octet_length(sealed) BETWEEN 33 AND 4194336),
 PRIMARY KEY(environment,owner_id,generation)
);

CREATE TABLE authority.inbox_flags (
 environment text NOT NULL, owner_id text NOT NULL CHECK(owner_id<>''),
 generation bigint NOT NULL CHECK(generation>0), room text NOT NULL,
 revision bigint NOT NULL CHECK(revision BETWEEN 1 AND 9007199254740991),
 sealed bytea NOT NULL CHECK(octet_length(sealed) BETWEEN 33 AND 4194336),
 PRIMARY KEY(environment,owner_id,generation,room),
 FOREIGN KEY(environment,room) REFERENCES authority.room(environment,room_id)
);

-- One protected claim per body and an optional distinct quote lease.
CREATE TABLE authority.message_material (
 ref text PRIMARY KEY REFERENCES m2.reference_leases(ref),
 quote_ref text UNIQUE REFERENCES m2.reference_leases(ref),
 environment text NOT NULL, room text NOT NULL, owner_id text NOT NULL CHECK(owner_id<>''),
 generation bigint NOT NULL CHECK(generation>0),
 scope_hash bytea NOT NULL CHECK(octet_length(scope_hash)=32),
 operation_id text NOT NULL CHECK(operation_id<>''),
 kind text NOT NULL CHECK(kind IN ('sendMessage','editMessage')),
 binding text NOT NULL CHECK(binding ~ '^[a-f0-9]{64}$'),
 related_id text NOT NULL, until_at timestamptz NOT NULL,
 sealed bytea CHECK(octet_length(sealed) BETWEEN 33 AND 4194336),
 revoked boolean NOT NULL DEFAULT false,
 -- Never reuse the issuance ciphertext column as a mutable use receipt.
 -- The application binds the receipt AEAD to sha256(sealed) plus the
 -- original command and grant scope. It cannot reissue a consumed row.
 use_sealed bytea CHECK(octet_length(use_sealed) BETWEEN 33 AND 4194336),
 accepted_at timestamptz, commit_before timestamptz, message_id text, seq bigint, revision bigint, send_event text,
 FOREIGN KEY(environment,room) REFERENCES authority.room(environment,room_id),
 FOREIGN KEY(room,message_id) REFERENCES m2.message_rows(room,id) DEFERRABLE INITIALLY DEFERRED,
 CHECK((kind='sendMessage' AND ((quote_ref IS NULL)=(related_id=''))) OR
       (kind='editMessage' AND quote_ref IS NULL AND related_id<>'')),
 CHECK(quote_ref IS NULL OR quote_ref<>ref),
 CHECK(revoked=(sealed IS NULL)),
 CHECK((accepted_at IS NULL)=(use_sealed IS NULL)),
 CHECK(use_sealed IS NULL OR use_sealed<>sealed),
 CHECK((accepted_at IS NULL AND commit_before IS NULL AND message_id IS NULL AND seq IS NULL AND revision IS NULL AND send_event IS NULL)
 OR (accepted_at IS NOT NULL AND commit_before IS NOT NULL AND accepted_at<commit_before
 AND commit_before<=until_at AND NOT revoked AND message_id IS NOT NULL AND message_id<>''
 AND seq IS NOT NULL AND seq BETWEEN 1 AND 9007199254740991 AND revision IS NOT NULL
 AND ((kind='sendMessage' AND revision=1 AND send_event IS NOT NULL AND send_event<>'')
 OR (kind='editMessage' AND revision BETWEEN 2 AND 9007199254740991 AND send_event IS NULL AND related_id=message_id))))
);
CREATE UNIQUE INDEX message_material_used ON authority.message_material(environment,owner_id,generation,operation_id)
 WHERE accepted_at IS NOT NULL;
CREATE INDEX message_material_pending ON authority.message_material(environment,room,related_id)
 WHERE accepted_at IS NULL AND NOT revoked;

-- SQLAtom journals the exact send or edit after CheckChange.
CREATE FUNCTION authority.assert_message_use() RETURNS trigger
 LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $$
BEGIN
 IF TG_OP='UPDATE' AND (OLD.accepted_at IS NOT NULL OR OLD.revoked) THEN
  RAISE EXCEPTION 'spent message material';
 END IF;
 -- An existing issuance may only be revoked or consumed. Lock the
 -- authorized body, excerpt and original subject across that transition.
 IF TG_OP='INSERT' THEN
  IF NEW.accepted_at IS NOT NULL OR NEW.revoked THEN RAISE EXCEPTION 'missing issuance'; END IF;
 ELSIF (OLD.ref,OLD.quote_ref,OLD.environment,OLD.room,OLD.owner_id,OLD.generation,
        OLD.scope_hash,OLD.operation_id,OLD.kind,OLD.binding,OLD.related_id,OLD.until_at)
  IS DISTINCT FROM (NEW.ref,NEW.quote_ref,NEW.environment,NEW.room,NEW.owner_id,NEW.generation,
        NEW.scope_hash,NEW.operation_id,NEW.kind,NEW.binding,NEW.related_id,NEW.until_at)
  OR (NEW.revoked AND (NEW.sealed IS NOT NULL OR NEW.use_sealed IS NOT NULL))
  OR (NOT NEW.revoked AND (NEW.accepted_at IS NULL OR NEW.sealed IS DISTINCT FROM OLD.sealed
     OR OLD.use_sealed IS NOT NULL OR NEW.use_sealed IS NULL)) THEN
  RAISE EXCEPTION 'changed message authorization';
 END IF;
 IF NEW.accepted_at IS NULL THEN RETURN NULL; END IF;
 IF NOT EXISTS (
  SELECT FROM m2.operations o JOIN m2.message_rows m ON m.room=NEW.room AND m.id=NEW.message_id
  JOIN m2.changes ch ON ch.source_event=o.event_id AND ch.owner_id=o.owner_id AND ch.generation=o.generation
  JOIN m2.reference_leases l ON l.ref=NEW.ref AND l.room=m.room AND l.purpose='message'
   AND l.owner_id=o.owner_id AND l.generation=o.generation AND l.scope_hash=NEW.scope_hash
  WHERE o.owner_id=NEW.owner_id AND o.generation=NEW.generation AND o.operation_id=NEW.operation_id
  AND o.kind=NEW.kind AND o.binding=NEW.binding AND o.subject=m.id AND o.item_seq=m.seq
  AND o.revision=m.revision AND o.committed_at=NEW.accepted_at
  AND m.seq=NEW.seq AND m.revision=NEW.revision AND o.event_id<>'' AND ch.event_id<>''
  AND o.xmin=pg_current_xact_id()::xid AND m.xmin=o.xmin AND ch.xmin=o.xmin AND l.xmin=o.xmin
  AND l.revoked AND l.until_at>=NEW.commit_before
  AND (NEW.kind='editMessage' AND NEW.related_id=m.id
    OR NEW.kind='sendMessage' AND (
     NEW.quote_ref IS NULL AND (convert_from(m.encoded,'UTF8')::jsonb->'Quote') =
      '{"Source":"","Version":0,"Excerpt":{"Ref":"","Room":"","Version":0,"Purpose":"","Author":{"ID":"","Generation":0}}}'::jsonb
     OR NEW.quote_ref IS NOT NULL AND EXISTS (
      SELECT FROM m2.reference_leases q
       JOIN m2.message_rows src ON src.room=q.room AND src.id=NEW.related_id
      WHERE q.ref=NEW.quote_ref AND q.owner_id=o.owner_id AND q.generation=o.generation
       AND q.room=m.room AND q.purpose='quote' AND q.scope_hash=l.scope_hash
       AND q.revoked AND q.xmin=o.xmin AND q.until_at>=NEW.commit_before
       AND src.seq<m.seq AND src.id<>m.id
       AND convert_from(src.encoded,'UTF8')::jsonb @> jsonb_build_object(
        'ID',src.id,'Room',src.room,'Seq',src.seq,'Version',src.revision,'Removed',false,'Expired',false)
       AND (convert_from(m.encoded,'UTF8')::jsonb->'Quote')=jsonb_build_object(
        'Source',NEW.related_id,'Version',src.revision,
        'Excerpt',jsonb_build_object('Ref',q.ref,'Version',q.ref_version,'Room',q.room,'Purpose',q.purpose,
         'Author',jsonb_build_object('ID',q.owner_id,'Generation',q.generation))))
    ))
  AND convert_from(m.encoded,'UTF8')::jsonb @> jsonb_build_object('Removed',false,'Expired',false,
   'Author',jsonb_build_object('ID',o.owner_id,'Generation',o.generation),'ContentSince',o.revision,
   'ID',m.id,'Room',m.room,'Seq',m.seq,'Version',m.revision,
   'Body',jsonb_build_object('Ref',NEW.ref,'Version',l.ref_version,'Room',l.room,'Purpose',l.purpose,
    'Author',jsonb_build_object('ID',l.owner_id,'Generation',l.generation)))
  AND ch.room=m.room AND ch.subject=m.id AND ch.message_seq=m.seq AND ch.revision=m.revision
  AND ((o.kind='sendMessage' AND o.resource=m.room AND o.event_id=NEW.send_event AND ch.kind='message.created')
    OR (o.kind='editMessage' AND o.resource=m.id AND ch.kind='message.edited'))
 ) OR NEW.accepted_at<transaction_timestamp() OR NEW.accepted_at>clock_timestamp()
 OR NOT isfinite(NEW.commit_before) OR NEW.commit_before<=clock_timestamp() THEN
  RAISE EXCEPTION 'message authorization mismatch';
 END IF;
 RETURN NULL;
END;
$$;
REVOKE ALL ON FUNCTION authority.assert_message_use() FROM PUBLIC;
CREATE CONSTRAINT TRIGGER check_message_use AFTER INSERT OR UPDATE ON authority.message_material
 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
 EXECUTE FUNCTION authority.assert_message_use();

-- Allowed actions, or one removal digest and its audience.
CREATE TABLE authority.message_permission (
 environment text NOT NULL, room text NOT NULL, message_id text NOT NULL,
 revision bigint NOT NULL CHECK(revision BETWEEN 2 AND 9007199254740991),
 seq bigint NOT NULL CHECK(seq>0), room_revision bigint NOT NULL CHECK(room_revision>0),
 owner_id text NOT NULL, generation bigint NOT NULL CHECK(generation>0),
 device_id text NOT NULL, device_epoch bigint NOT NULL, pin_epoch bigint NOT NULL,
 device_revision bigint NOT NULL, issued_epoch bigint NOT NULL, session_hash bytea NOT NULL,
 scope_hash bytea NOT NULL CHECK(octet_length(scope_hash)=32),
 accepted_at timestamptz NOT NULL, until_at timestamptz NOT NULL,
 allowed jsonb NOT NULL CHECK(jsonb_typeof(allowed)='array' AND jsonb_array_length(allowed) BETWEEN 1 AND 6),
 visibility text NOT NULL, audience bytea,
 PRIMARY KEY(environment,room,message_id,revision),
 CHECK(isfinite(accepted_at) AND isfinite(until_at) AND until_at>accepted_at),
 CHECK((visibility='' AND audience IS NULL) OR (visibility IN ('self','all') AND audience IS NOT NULL
  AND octet_length(audience)=32 AND jsonb_array_length(allowed)=1))
);

CREATE TABLE authority.message_cleanup (
 environment text NOT NULL, room text NOT NULL, message_id text NOT NULL,
 revision bigint NOT NULL, seq bigint NOT NULL,
 owner_id text NOT NULL, generation bigint NOT NULL, scope_hash bytea NOT NULL,
 visibility text NOT NULL CHECK(visibility IN ('self','all')),
 binding text NOT NULL CHECK(binding ~ '^[a-f0-9]{64}$'),
 state_hash bytea NOT NULL CHECK(octet_length(state_hash)=32),
 sealed bytea NOT NULL CHECK(octet_length(sealed) BETWEEN 33 AND 4194336),
 created_at timestamptz NOT NULL, delivered_at timestamptz,
 PRIMARY KEY(environment,room,message_id,revision),
 FOREIGN KEY(environment,room,message_id,revision) REFERENCES authority.message_permission,
 CHECK(delivered_at IS NULL OR delivered_at>=created_at)
);
CREATE INDEX message_cleanup_pending ON authority.message_cleanup(environment,created_at) WHERE delivered_at IS NULL;
REVOKE ALL ON authority.alert_preferences,authority.inbox_flags,authority.message_material,
 authority.message_permission,authority.message_cleanup FROM PUBLIC;

-- Both writes require the same fresh, authorized journal entry.
CREATE FUNCTION authority.assert_message_permission() RETURNS trigger
 LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $$
DECLARE
 p authority.message_permission;
 op m2.operations;
 tid xid := pg_current_xact_id()::xid;
 removing boolean;
BEGIN
 IF current_setting('transaction_isolation')<>'serializable' OR pg_is_in_recovery() THEN
  RAISE EXCEPTION 'primary writer required';
 END IF;
 IF TG_OP='UPDATE' THEN
  IF OLD.delivered_at IS NOT NULL OR NEW.delivered_at IS NULL OR NEW.delivered_at>clock_timestamp()
   OR (to_jsonb(NEW)-'delivered_at')<>(to_jsonb(OLD)-'delivered_at') THEN
   RAISE EXCEPTION 'invalid cleanup acknowledgment';
  END IF;
  RETURN NULL;
 END IF;
 SELECT a.* INTO STRICT p FROM authority.message_permission a
 WHERE (a.environment,a.room,a.message_id,a.revision)=(NEW.environment,NEW.room,NEW.message_id,NEW.revision)
 AND a.xmin=tid;
 removing := p.visibility<>'';
 IF TG_TABLE_NAME='message_cleanup' AND NOT removing THEN
  RAISE EXCEPTION 'missing removal permission';
 END IF;
 SELECT o.* INTO STRICT op FROM m2.operations o
 WHERE o.xmin=tid AND o.owner_id=p.owner_id AND o.generation=p.generation
 AND octet_length(o.operation_id) BETWEEN 1 AND 512 AND o.event_id<>'' AND o.resource=p.message_id AND o.subject=p.message_id
 AND o.item_seq=p.seq AND o.revision=p.revision AND o.committed_at=p.accepted_at
 AND o.kind=CASE WHEN removing THEN 'removeMessage' ELSE 'messageAction' END AND p.allowed ? o.binding;
 IF NOT EXISTS (
  SELECT FROM m2.changes ch WHERE ch.source_event=op.event_id
  HAVING count(*) FILTER(WHERE ch.owner_id=p.owner_id AND ch.generation=p.generation)=1
   AND count(*)=count(DISTINCT (ch.owner_id,ch.generation))
   AND bool_and(ch.xmin=tid AND ch.room=p.room AND ch.subject=p.message_id AND ch.message_seq=p.seq
    AND ch.revision=p.revision AND ch.event_id<>'' AND ch.owner_id ~ '^[A-Za-z0-9_-]{1,96}$'
    AND ch.kind=CASE WHEN removing THEN 'message.removed' ELSE 'message.changed' END)
   AND (p.visibility<>'self' OR count(*)=1)
   AND (NOT removing OR p.audience=sha256(convert_to(string_agg(ch.owner_id||':'||ch.generation::text,
    ',' ORDER BY ch.owner_id COLLATE "C",ch.generation),'UTF8')))
 ) THEN RAISE EXCEPTION 'message change mismatch'; END IF;
 IF NOT EXISTS (
  SELECT FROM authority.device d JOIN d1.accounts a ON a.id=d.account_id AND a.generation=d.generation
  JOIN authority.principal u ON (u.environment,u.account_id,u.generation,u.pin_epoch)=(d.environment,d.account_id,d.generation,d.pin_epoch)
  JOIN d1.control ctl ON ctl.singleton AND ctl.environment=d.environment
  JOIN authority.room r ON r.environment=d.environment AND r.room_id=p.room
  JOIN m2.message_rows m ON m.room=p.room AND m.id=p.message_id
  WHERE d.environment=p.environment AND d.account_id=p.owner_id AND d.generation=p.generation
  AND d.device_id=p.device_id AND d.device_epoch=p.device_epoch AND d.pin_epoch=p.pin_epoch
  AND d.revision=p.device_revision AND d.issued_epoch=p.issued_epoch AND sha256(d.session_digest)=p.session_hash
  -- The durable work key must be reproducible from this locked session,
  -- independent of any value copied from the cleanup queue.
  AND octet_length(d.session_digest)=32
  AND p.scope_hash=sha256(convert_to('message-scope-v1:' ||
    encode(convert_to(d.environment,'UTF8'),'hex')||':'||encode(convert_to(d.account_id,'UTF8'),'hex')||':'||
    d.generation::text||':'||encode(convert_to(d.device_id,'UTF8'),'hex')||':'||
    d.device_epoch::text||':'||d.pin_epoch::text||':'||encode(d.session_digest,'hex'),'UTF8'))
  AND (d.blocked_until IS NULL OR d.blocked_until<=p.accepted_at)
  AND NOT EXISTS (SELECT FROM authority.retired z WHERE (z.environment,z.account_id,z.generation)=(d.environment,d.account_id,d.generation))
  AND d.issued_epoch=a.epoch AND a.status='active' AND d.unlocked AND NOT d.revoked AND NOT d.remote_locked
  AND d.valid_until>=p.until_at AND r.revision=p.room_revision AND r.head>=p.seq
  AND (r.kind<>'group' OR EXISTS (SELECT FROM d1.groups WHERE id=r.room_id AND status='active'))
  AND (removing OR convert_from(m.encoded,'UTF8')::jsonb @> '{"Removed":false,"Expired":false}')
  AND m.xmin=tid AND m.seq=p.seq AND m.revision=p.revision
 ) THEN RAISE EXCEPTION 'stale message permission'; END IF;
 IF removing THEN
  IF NOT EXISTS (
   SELECT FROM authority.message_cleanup d JOIN m2.message_rows m ON m.room=d.room AND m.id=d.message_id
   CROSS JOIN LATERAL (SELECT convert_from(m.encoded,'UTF8')::jsonb AS value) j
   WHERE d.environment=p.environment AND d.room=p.room AND d.message_id=p.message_id AND d.revision=p.revision
   AND d.xmin=tid AND d.delivered_at IS NULL AND d.seq=p.seq AND d.visibility=p.visibility
   AND d.owner_id=p.owner_id AND d.generation=p.generation AND d.scope_hash=p.scope_hash
   AND d.created_at=p.accepted_at AND d.binding=op.binding AND d.state_hash=sha256(m.encoded)
   AND j.value @> jsonb_build_object('ID',p.message_id,'Room',p.room,'Seq',p.seq,'Version',p.revision,
    'Expired',false,'Removed',p.visibility='all')
   AND CASE WHEN p.visibility='all' THEN
    j.value @> '{"Body":{"Ref":""},"Media":{"Object":"","Grant":""},"Quote":{"Source":""},"Hidden":null}'
   ELSE j.value->'Hidden' @> jsonb_build_array(jsonb_build_object('Value',true,'Key',
    jsonb_build_object('ID',p.owner_id,'Generation',p.generation))) END
  ) THEN RAISE EXCEPTION 'missing authorized tombstone'; END IF;
  IF EXISTS (SELECT FROM m2.quota_charges q WHERE q.environment=p.environment AND q.room_id=p.room
    AND (q.message_id=p.message_id OR q.message_seq=p.seq)
    AND (p.visibility='all' OR (q.owner_id=p.owner_id AND q.generation=p.generation)))
   OR EXISTS (SELECT FROM m2.object_refs x WHERE x.room=p.room AND (x.message_id=p.message_id OR x.seq=p.seq)
    AND (p.visibility='all' AND NOT x.revoked OR EXISTS (
     SELECT FROM m2.object_grants g WHERE g.room=x.room AND g.ref=x.ref AND NOT g.revoked
      AND (p.visibility='all' OR (g.owner_id=p.owner_id AND g.generation=p.generation))) OR EXISTS (
     SELECT FROM m2.object_leases l WHERE l.room=x.room AND l.ref=x.ref
      AND (p.visibility='all' OR (l.owner_id=p.owner_id AND l.generation=p.generation)))))
  THEN RAISE EXCEPTION 'incomplete removal'; END IF;
 END IF;
 IF p.accepted_at<transaction_timestamp() OR p.accepted_at>clock_timestamp() OR p.until_at<=clock_timestamp() THEN
  RAISE EXCEPTION 'stale authorization';
 END IF;
 RETURN NULL;
END;
$$;
REVOKE ALL ON FUNCTION authority.assert_message_permission() FROM PUBLIC;
CREATE CONSTRAINT TRIGGER check_message_permission AFTER INSERT ON authority.message_permission
 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION authority.assert_message_permission();
CREATE CONSTRAINT TRIGGER check_message_cleanup AFTER INSERT OR UPDATE ON authority.message_cleanup
 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION authority.assert_message_permission();
