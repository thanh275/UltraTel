-- Offline, after d1, authority, host/otp.sql, EntryClaimDDL,
-- FlowVaultDDL, identity/link_rows.sql, PINAuthorityDDL, ControlRevisionDDL,
-- host/entry_admission.sql and identity/entry_authority.sql.
-- All references are opaque. The original request deadline and the much
-- shorter current command/OTP deadline have different lifetimes.
-- Only the narrow control head reader needs definer rights. The shared entry_flow
-- triggers need SELECT(environment,flow_id) on edit_grant for every writer.
-- Those keys must be visible even under row policies. A matching key then
-- requires the edit or cancellation writer, with column privileges for the
-- relevant branch. No shared writer needs access to a sealed edit payload.
-- The edit writer can insert grant, authorization and event rows. Restrict
-- grant UPDATE to version, stage, claim_id, command, until_at, challenge_id, proof_op
-- plus challenge_issued, challenge_expires, challenge_retry, sealed,
-- account_row and registry_row. Only the active identity writer changes
-- these transaction-local tuple references. They carry no standalone
-- authority. The separate cancellation branch updates only stage, version,
-- claim_id, until_at, proof_op and sealed. All other grant columns are immutable.
-- Restrict authorization UPDATE to consumed_by. Events, spent
-- PINs and known installations are append-only. Read already consumed OTP
-- proofs without locks. The OTP consumer/retirement path updates consumed_at.
-- Only edit writers need EXECUTE on edit_control_head, edit_admission and
-- edit_lineage plus the two existing key/nonce readers. The head reader
-- must see every installation head, including under row security.
CREATE TABLE authority.edit_grant (
 environment text NOT NULL, flow_id text NOT NULL,
 version bigint NOT NULL CHECK(version BETWEEN 1 AND 9007199254740991),
 stage text NOT NULL CHECK(stage IN ('challenge','authorized','committed','cancelled')),
 installation text NOT NULL, device text NOT NULL, claim_id text NOT NULL,
 origin_claim text NOT NULL, command text NOT NULL CHECK(length(command) BETWEEN 1 AND 256),
 policy_revision bigint NOT NULL CHECK(policy_revision BETWEEN 1 AND 9007199254740991),
 control_revision bigint NOT NULL CHECK(control_revision BETWEEN 1 AND 9007199254740991),
 device_revision bigint NOT NULL CHECK(device_revision>0),
 device_epoch bigint NOT NULL CHECK(device_epoch>0),
 device_until timestamptz NOT NULL CHECK(isfinite(device_until)),
 account_id text NOT NULL, generation bigint NOT NULL,
 -- Issuance values remain unchanged even on the terminal grant. Only the
 -- changeIdentity transaction advances the account and registry by one.
 account_version bigint NOT NULL CHECK(account_version BETWEEN 1 AND 9223372036854775806),
 account_epoch bigint NOT NULL CHECK(account_epoch>0),
 registry_version bigint NOT NULL CHECK(registry_version BETWEEN 1 AND 9223372036854775806),
 -- Compared only by the deferred trigger of this same transaction.
 -- Scope and logical versions remain mandatory for all reads.
 account_row tid, registry_row tid,
 CHECK((stage='committed')=(account_row IS NOT NULL)),
 CHECK((stage='committed')=(registry_row IS NOT NULL)),
 owner_revision bigint NOT NULL CHECK(owner_revision BETWEEN 1 AND 9007199254740990),
 pin_epoch bigint NOT NULL CHECK(pin_epoch>0),
 challenge_id text NOT NULL, proof_op text,
 -- Preserve the exact issued challenge, including after OTP consumption.
 -- Only a genuine resend on a challenge-stage grant can replace this tuple.
 challenge_issued timestamptz NOT NULL CHECK(isfinite(challenge_issued)),
 challenge_expires timestamptz NOT NULL CHECK(isfinite(challenge_expires)),
 challenge_retry timestamptz NOT NULL CHECK(isfinite(challenge_retry)),
 flow_until timestamptz NOT NULL CHECK(isfinite(flow_until)),
 until_at timestamptz NOT NULL CHECK(isfinite(until_at)),
 sealed bytea CHECK(octet_length(sealed) BETWEEN 1 AND 131072),
 PRIMARY KEY(environment,flow_id), UNIQUE(environment,claim_id),
 CHECK((stage='cancelled')=(sealed IS NULL)),
 CHECK(challenge_issued<challenge_expires AND challenge_expires<=flow_until AND challenge_issued<challenge_retry),
 CHECK(stage='cancelled' OR (challenge_issued<until_at AND until_at<=challenge_expires)),
 CHECK(stage='cancelled' OR until_at<=device_until),
 FOREIGN KEY(environment,origin_claim) REFERENCES authority.entry_claim,
 FOREIGN KEY(environment,account_id,generation) REFERENCES authority.principal,
 FOREIGN KEY(environment,flow_id) REFERENCES authority.entry_flow,
 FOREIGN KEY(environment,challenge_id) REFERENCES otp.challenge,
 FOREIGN KEY(environment,proof_op) REFERENCES otp.proof,
 FOREIGN KEY(environment,claim_id) REFERENCES authority.entry_claim
);

CREATE TABLE authority.edit_authorization (
 environment text NOT NULL,flow_id text NOT NULL,version bigint NOT NULL CHECK(version>1),
 proof_ref text NOT NULL CHECK(proof_ref ~ '^[A-Za-z0-9_-]{1,96}$'),
 owner_revision bigint NOT NULL CHECK(owner_revision>0),
 account_version bigint NOT NULL CHECK(account_version BETWEEN 1 AND 9223372036854775806),
 issued_by text NOT NULL, proof_op text NOT NULL, consumed_by text,
 PRIMARY KEY(environment,proof_ref),UNIQUE(environment,flow_id),UNIQUE(environment,consumed_by),
 UNIQUE(environment,issued_by),UNIQUE(environment,proof_op),
 CHECK(consumed_by IS DISTINCT FROM issued_by AND proof_ref<>issued_by AND proof_ref<>proof_op),
 FOREIGN KEY(environment,flow_id) REFERENCES authority.edit_grant,
 FOREIGN KEY(environment,proof_op) REFERENCES otp.proof,
 FOREIGN KEY(environment,issued_by) REFERENCES authority.entry_claim,
 FOREIGN KEY(environment,consumed_by) REFERENCES authority.entry_claim
);

CREATE TABLE authority.edit_event (
 environment text NOT NULL,claim_id text NOT NULL,event_id text NOT NULL CHECK(event_id ~ '^[0-9a-f]{48}$'),
 sealed bytea NOT NULL CHECK(octet_length(sealed) BETWEEN 1 AND 4194304),
 PRIMARY KEY(environment,claim_id),UNIQUE(environment,event_id),
 FOREIGN KEY(environment,claim_id) REFERENCES authority.entry_claim
);

-- Unlock and refresh reserve this head after locking the registry. An edit
-- holds that same registry lock and the actor device lock before this read.
-- Only a genuinely absent row means bootstrap revision 1. A pending or
-- unpaired head fails closed. Never give edit writers UPDATE on the head.
CREATE FUNCTION authority.edit_control_head(env text,dev text,inst text)
 RETURNS bigint LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $$
 WITH head AS MATERIALIZED (
  SELECT * FROM authority.control_revision r
  WHERE r.environment=env AND r.device=dev AND r.installation=inst FOR SHARE OF r
 )
 SELECT CASE WHEN NOT EXISTS (SELECT FROM head) THEN 1::bigint ELSE (
   SELECT h.revision FROM head h JOIN authority.entry_claim a
    USING(environment,claim_id,action,device,installation,binding,until_at)
   WHERE a.admitted_tx<>pg_current_xact_id() AND NOT a.denied AND a.issue_ref IS NULL
    AND a.finalized_at BETWEEN a.admitted_at AND clock_timestamp() AND a.finalized_at<a.until_at
    AND a.reply=h.reply AND (convert_from(h.reply,'UTF8')::jsonb->'control_revision')=to_jsonb(h.revision)
 ) END WHERE current_setting('transaction_isolation')='serializable' AND NOT pg_is_in_recovery()
$$;
REVOKE ALL ON FUNCTION authority.edit_control_head(text,text,text) FROM PUBLIC;

-- Bind the actual execute nonce to its exact claim, policy and live key.
-- Historical commands must have finished while their own admissions were
-- live. Their short TTL need not cover a later OTP or commit. Revocations
-- remain effective even after finalization. The two existing lock functions
-- hold both rows without giving this role permission to mutate either.
CREATE FUNCTION authority.edit_admission(env text,command_id text,op text)
 RETURNS TABLE(policy_revision bigint,key_id bytea,certificate_hash bytea,device text,installation text)
 LANGUAGE sql SET search_path=pg_catalog AS $$
 SELECT n.policy_revision,n.key_id,n.certificate_hash,n.device,n.installation
 FROM d1.control d JOIN authority.lock_entry_nonce(env,NULL,op) n ON n.environment=d.environment
 JOIN authority.lock_entry_key(env,n.key_id) k ON k.environment=n.environment AND k.key_id=n.key_id
 JOIN authority.entry_claim a ON a.environment=n.environment AND a.claim_id=n.claim_id
 WHERE d.singleton AND d.environment=env AND d.revision=n.policy_revision
 AND n.mode='execute' AND n.operation=op AND n.claim_id=command_id AND n.action=a.action
 AND a.action IN ('beginEdit','sendOTP','checkOTP','changeIdentity')
 AND n.device=a.device AND n.installation=a.installation AND n.binding=a.binding
 AND n.revoked_at IS NULL AND n.consumed_at<=a.admitted_at AND n.valid_until=a.until_at
 AND k.device=n.device AND k.installation=n.installation AND k.certificate_hash=n.certificate_hash
 AND k.revoked_at IS NULL AND k.not_before<=n.consumed_at AND k.not_after>=n.valid_until
 AND k.not_after>clock_timestamp() AND a.admitted_at<=clock_timestamp()
 AND ((a.admitted_tx=pg_current_xact_id() AND a.until_at>clock_timestamp())
   OR (a.admitted_tx<>pg_current_xact_id() AND a.finalized_at BETWEEN a.admitted_at AND clock_timestamp()
       AND a.finalized_at<a.until_at))
 FOR SHARE OF d,a
$$;
REVOKE ALL ON FUNCTION authority.edit_admission(text,text,text) FROM PUBLIC;

-- Check the original PIN command even after a resend. The current challenge
-- issuer, any OTP attempt, and the active command must use the same admission
-- key and policy. A spent proof is read only. The authorization retains the
-- verification operation after the grant advances to committed.
CREATE FUNCTION authority.edit_lineage(env text,flow text,command_id text,op text)
 RETURNS boolean LANGUAGE sql SET search_path=pg_catalog AS $$
 SELECT EXISTS (
  SELECT FROM authority.edit_grant h
  JOIN authority.entry_claim a ON a.environment=h.environment AND a.claim_id=h.origin_claim
  JOIN authority.spent_pin s ON s.environment=a.environment AND s.claim_id=a.claim_id
  JOIN otp.challenge initial ON initial.environment=a.environment AND initial.challenge_id=a.issue_ref
  JOIN otp.challenge k ON k.environment=h.environment AND k.challenge_id=h.challenge_id
  JOIN authority.entry_claim i ON i.environment=k.environment AND i.issue_ref=k.challenge_id
  JOIN authority.entry_claim c ON c.environment=h.environment AND c.claim_id=command_id
  JOIN authority.edit_admission(env,command_id,op) n ON n.policy_revision=h.policy_revision
   AND n.device=h.device AND n.installation=h.installation
  JOIN authority.edit_admission(env,a.claim_id,initial.issue_op) b
   ON (b.policy_revision,b.key_id,b.certificate_hash)=(n.policy_revision,n.key_id,n.certificate_hash)
  JOIN authority.edit_admission(env,i.claim_id,k.issue_op) j
   ON (j.policy_revision,j.key_id,j.certificate_hash)=(n.policy_revision,n.key_id,n.certificate_hash)
  LEFT JOIN authority.edit_authorization x ON x.environment=h.environment AND x.flow_id=h.flow_id
  WHERE h.environment=env AND h.flow_id=flow AND h.stage<>'cancelled'
   AND h.control_revision=authority.edit_control_head(env,h.device,h.installation)
   AND c.admitted_tx=pg_current_xact_id() AND c.device=h.device AND c.installation=h.installation
   AND a.action='beginEdit' AND NOT a.denied AND a.device=h.device AND a.installation=h.installation
   AND s.consumed_at BETWEEN a.admitted_at AND a.finalized_at
   AND a.issue_flow=h.flow_id AND initial.flow_id=h.flow_id AND initial.device=h.device
   AND (initial.destination_ref,initial.purpose,initial.channel)=(k.destination_ref,k.purpose,k.channel)
   AND (a.issue_target,a.issue_purpose,a.issue_channel)=(k.destination_ref,k.purpose,k.channel)
   AND (a.issued_at,a.issue_expires,a.issue_retry)=(initial.issued_at,initial.expires_at,initial.retry_at)
   AND i.device=h.device AND i.installation=h.installation AND NOT i.denied
   AND ((i.action='beginEdit' AND i.claim_id=a.claim_id) OR (i.action='sendOTP' AND i.admitted_at>=a.finalized_at))
   AND k.flow_id=h.flow_id AND k.device=h.device AND i.issue_flow=h.flow_id
   AND (i.issue_target,i.issue_purpose,i.issue_channel)=(k.destination_ref,k.purpose,k.channel)
   AND (i.issued_at,i.issue_expires,i.issue_retry)=(k.issued_at,k.expires_at,k.retry_at)
   AND (h.challenge_issued,h.challenge_expires,h.challenge_retry)=(k.issued_at,k.expires_at,k.retry_at)
   AND (c.action NOT IN ('checkOTP','changeIdentity') OR
        (c.admitted_at>=k.issued_at AND k.expires_at>clock_timestamp()))
   AND i.finalized_at>=k.issued_at AND i.finalized_at<k.expires_at
   AND ((h.stage='challenge' AND x.flow_id IS NULL AND h.proof_op IS NULL
         AND h.claim_id=i.claim_id AND h.command=k.issue_op)
    OR EXISTS (
     SELECT FROM authority.entry_claim p
     JOIN otp.proof v ON v.environment=p.environment AND v.challenge_id=k.challenge_id
      AND v.operation_id=coalesce(h.proof_op,x.proof_op)
     JOIN authority.edit_admission(env,p.claim_id,v.operation_id) z
      ON (z.policy_revision,z.key_id,z.certificate_hash)=(n.policy_revision,n.key_id,n.certificate_hash)
     WHERE p.environment=h.environment AND p.claim_id=coalesce(x.issued_by,h.claim_id)
      AND p.device=h.device AND p.installation=h.installation
      AND p.action='checkOTP' AND p.admitted_at>=i.finalized_at AND p.finalized_at<k.expires_at
      AND v.matched<>p.denied AND v.consumed_at BETWEEN p.admitted_at AND p.finalized_at
      AND v.staged_at BETWEEN k.issued_at AND v.consumed_at
      AND (v.replay_tag IS NOT NULL)=(k.channel='sms' AND v.matched)
      AND ((h.stage='challenge' AND p.denied AND x.flow_id IS NULL
            AND h.proof_op=v.operation_id AND h.command=h.proof_op AND h.claim_id=p.claim_id)
       OR (NOT p.denied AND x.issued_by=p.claim_id AND x.proof_op=v.operation_id
        AND x.owner_revision=h.owner_revision AND x.account_version=h.account_version
        AND k.state='consumed' AND k.tag IS NULL
        AND ((h.stage='authorized' AND h.proof_op=x.proof_op AND h.command=h.proof_op
              AND h.claim_id=p.claim_id AND h.version=x.version)
          OR (h.stage='committed' AND h.proof_op IS NULL AND x.consumed_by=h.claim_id
              AND h.version=x.version+1 AND p.finalized_at<=c.admitted_at)))))
   )
 )
$$;
REVOKE ALL ON FUNCTION authority.edit_lineage(text,text,text,text) FROM PUBLIC;

-- SQLFlowRows cancels even an expired request. Keep the one-use tombstone
-- and discard private edit metadata. A normal commit is allowed through
-- only after its exact post-OTP proof was consumed in this transaction.
CREATE FUNCTION authority.edit_terminal() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $$
DECLARE h record;
        c record;
BEGIN
 -- Do not plan a locking query for an unrelated login, QR or enrollment.
 -- The caller already holds the exact entry_flow row throughout this check.
 IF NOT EXISTS (SELECT 1 FROM authority.edit_grant
    WHERE environment=NEW.environment AND flow_id=NEW.flow_id) THEN
  RETURN NULL;
 END IF;
 SELECT environment,flow_id,version,stage,device,installation,claim_id INTO STRICT h
 FROM authority.edit_grant WHERE environment=NEW.environment AND flow_id=NEW.flow_id FOR UPDATE;
 IF h.version<>OLD.version OR NEW.version<>OLD.version+1 OR h.stage NOT IN ('authorized','challenge') THEN
  RAISE EXCEPTION 'invalid edit predecessor';
 END IF;
 SELECT claim_id,action,until_at INTO STRICT c FROM authority.entry_claim
 WHERE environment=h.environment AND device=h.device AND installation=h.installation
 AND action IN ('changeIdentity','cancelAuth') AND admitted_tx=pg_current_xact_id()
 AND NOT denied AND finalized_at IS NULL AND until_at>clock_timestamp();
 IF c.action='changeIdentity' THEN
  IF h.stage<>'authorized' OR NOT EXISTS (
    SELECT FROM authority.edit_authorization x
    JOIN authority.edit_grant g USING(environment,flow_id)
    JOIN otp.proof v ON v.environment=x.environment AND v.operation_id=x.proof_op
    JOIN otp.challenge k ON k.environment=v.environment AND k.challenge_id=v.challenge_id
    WHERE x.environment=h.environment AND x.flow_id=h.flow_id
    AND x.version=h.version AND x.issued_by=h.claim_id AND x.consumed_by=c.claim_id
    AND x.owner_revision=g.owner_revision AND x.account_version=g.account_version AND x.proof_op=g.proof_op
    AND v.matched AND v.consumed_at<k.expires_at AND k.state='consumed' AND k.tag IS NULL
    AND (g.challenge_id,g.challenge_issued,g.challenge_expires,g.challenge_retry)=
        (k.challenge_id,k.issued_at,k.expires_at,k.retry_at)
    AND k.issued_at<=clock_timestamp() AND k.expires_at>clock_timestamp()
    AND x.xmin=pg_current_xact_id()::xid
  ) THEN RAISE EXCEPTION 'missing edit authorization'; END IF;
  RETURN NULL;
 END IF;
 IF h.stage='authorized' THEN
  UPDATE authority.edit_authorization SET consumed_by=c.claim_id
  WHERE environment=h.environment AND flow_id=h.flow_id AND version=h.version
  AND issued_by=h.claim_id AND consumed_by IS NULL;
  IF NOT FOUND THEN RAISE EXCEPTION 'stale edit cancellation'; END IF;
 END IF;
 UPDATE authority.edit_grant SET stage='cancelled',version=NEW.version,claim_id=c.claim_id,
  until_at=c.until_at,proof_op=NULL,sealed=NULL
 WHERE environment=h.environment AND flow_id=h.flow_id AND version=h.version;
 IF NOT FOUND THEN RAISE EXCEPTION 'stale edit cancellation'; END IF;
 RETURN NULL;
END;
$$;
CREATE TRIGGER edit_terminal AFTER UPDATE ON authority.entry_flow
 FOR EACH ROW WHEN (NEW.terminal AND NOT OLD.terminal) EXECUTE FUNCTION authority.edit_terminal();

-- Check the final row image after the receipt, outbox and all projections.
CREATE FUNCTION authority.edit_deadline() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $$
DECLARE c record;
        k record;
        at_time timestamptz;
BEGIN
 IF TG_OP='UPDATE' AND
   (NEW.environment,NEW.flow_id,NEW.origin_claim,NEW.policy_revision,NEW.control_revision,
    NEW.device,NEW.installation,NEW.device_revision,NEW.device_epoch,NEW.device_until,
    NEW.account_id,NEW.generation,NEW.account_version,NEW.account_epoch,NEW.registry_version,
    NEW.owner_revision,NEW.pin_epoch,NEW.flow_until)
   IS DISTINCT FROM
   (OLD.environment,OLD.flow_id,OLD.origin_claim,OLD.policy_revision,OLD.control_revision,
    OLD.device,OLD.installation,OLD.device_revision,OLD.device_epoch,OLD.device_until,
    OLD.account_id,OLD.generation,OLD.account_version,OLD.account_epoch,OLD.registry_version,
    OLD.owner_revision,OLD.pin_epoch,OLD.flow_until)
 THEN RAISE EXCEPTION 'changed edit authority'; END IF;
 SELECT a.environment,a.claim_id,a.action,a.admitted_at,a.finalized_at,a.denied,
        a.issue_ref,a.issue_flow,a.issue_target,a.issue_channel,a.issue_purpose,
        a.issued_at,a.issue_expires,a.issue_retry INTO STRICT c
 FROM authority.entry_claim a JOIN authority.edit_grant h USING(environment,claim_id)
 JOIN authority.entry_flow f USING(environment,flow_id)
 WHERE a.environment=NEW.environment AND a.claim_id=NEW.claim_id AND a.device=NEW.device
 AND a.installation=NEW.installation AND h.flow_id=NEW.flow_id AND h.version=NEW.version
 AND h.stage=NEW.stage AND f.version=NEW.version AND f.terminal=(NEW.stage IN ('committed','cancelled'))
 AND a.admitted_tx=pg_current_xact_id() AND a.finalized_at IS NOT NULL AND a.finalized_at<NEW.until_at
 AND NEW.until_at<=a.until_at AND current_setting('transaction_isolation')='serializable';
 -- This predecessor check also applies to cancellation. Expiry must never
 -- prevent discarding a stale grant or retiring its one-use authorization.
 IF c.action='beginEdit' THEN
  IF TG_OP<>'INSERT' THEN RAISE EXCEPTION 'reused edit grant'; END IF;
 ELSIF TG_OP<>'UPDATE' OR NEW.version<>OLD.version+1 THEN
  RAISE EXCEPTION 'invalid edit transition';
 ELSIF c.action='sendOTP' THEN
  IF OLD.stage<>'challenge' OR NEW.challenge_id=OLD.challenge_id OR NEW.challenge_issued<OLD.challenge_retry
  THEN RAISE EXCEPTION 'invalid edit resend'; END IF;
 ELSIF (NEW.challenge_id,NEW.challenge_issued,NEW.challenge_expires,NEW.challenge_retry)
       IS DISTINCT FROM (OLD.challenge_id,OLD.challenge_issued,OLD.challenge_expires,OLD.challenge_retry)
       OR (c.action='checkOTP' AND OLD.stage<>'challenge')
       OR (c.action='changeIdentity' AND OLD.stage<>'authorized') THEN
  RAISE EXCEPTION 'changed edit challenge';
 END IF;
 IF NEW.stage='cancelled' THEN
  IF c.action<>'cancelAuth' OR c.denied OR NEW.sealed IS NOT NULL OR EXISTS (
    SELECT FROM authority.edit_authorization x WHERE x.environment=NEW.environment AND x.flow_id=NEW.flow_id
    AND x.consumed_by IS DISTINCT FROM c.claim_id
  ) OR EXISTS (SELECT FROM otp.challenge d WHERE d.environment=NEW.environment AND d.flow_id=NEW.flow_id
    AND d.state IN ('queued','sending','ready')) THEN RAISE EXCEPTION 'incomplete edit cancellation'; END IF;
 ELSE
  IF NOT authority.edit_lineage(NEW.environment,NEW.flow_id,NEW.claim_id,NEW.command) THEN
   RAISE EXCEPTION 'stale edit policy or admission';
  END IF;
  SELECT challenge_id,flow_id,destination_ref,channel,purpose,issued_at,expires_at,retry_at,state
  INTO STRICT k FROM otp.challenge
  WHERE environment=NEW.environment AND challenge_id=NEW.challenge_id AND flow_id=NEW.flow_id AND device=NEW.device;
  IF (NEW.challenge_issued,NEW.challenge_expires,NEW.challenge_retry)
        IS DISTINCT FROM (k.issued_at,k.expires_at,k.retry_at)
    OR c.finalized_at<k.issued_at OR NEW.until_at>k.expires_at
  THEN RAISE EXCEPTION 'invalid edit challenge interval'; END IF;
  -- Cancellation above only retires evidence. For every live transition,
  -- check the final projections after the host and receipt callbacks.
  IF NOT EXISTS (
    SELECT FROM authority.principal p JOIN authority.device d USING(environment,account_id,generation,pin_epoch)
    JOIN authority.known_installation i USING(environment,account_id,generation,device_id)
    JOIN authority.registry reg USING(environment,account_id,generation)
    JOIN d1.accounts a ON a.id=d.account_id AND a.generation=d.generation
    WHERE p.environment=NEW.environment AND p.account_id=NEW.account_id AND p.generation=NEW.generation
    AND a.epoch=NEW.account_epoch AND a.version=NEW.account_version+CASE WHEN NEW.stage='committed' THEN 1 ELSE 0 END
    AND reg.version=NEW.registry_version+CASE WHEN NEW.stage='committed' THEN 1 ELSE 0 END
    AND (a.xmin=pg_current_xact_id()::xid)=(NEW.stage='committed')
    AND (reg.xmin=pg_current_xact_id()::xid)=(NEW.stage='committed')
    AND (NEW.stage<>'committed' OR (a.ctid=NEW.account_row AND reg.ctid=NEW.registry_row))
    AND p.revision=NEW.owner_revision+CASE WHEN NEW.stage='committed' THEN 1 ELSE 0 END
    AND p.pin_epoch=NEW.pin_epoch+CASE WHEN NEW.stage='committed' AND k.purpose IN ('change_open','change_erase') THEN 1 ELSE 0 END
    AND d.device_id=NEW.device AND i.installation=NEW.installation AND d.valid_until=NEW.device_until
    AND d.valid_until>=NEW.until_at AND d.revision=NEW.device_revision+CASE WHEN p.pin_epoch=NEW.pin_epoch THEN 0 ELSE 1 END
    AND d.device_epoch=NEW.device_epoch+CASE WHEN p.pin_epoch=NEW.pin_epoch THEN 0 ELSE 1 END
    AND NOT d.remote_locked AND NOT d.revoked AND d.session_digest IS NOT NULL AND d.failures=0 AND d.blocked_until IS NULL
    AND d.unlocked=(p.pin_epoch=NEW.pin_epoch) AND a.status='active' AND a.epoch=d.issued_epoch
    AND NOT EXISTS (SELECT FROM authority.retired r WHERE r.environment=p.environment AND r.account_id=p.account_id AND r.generation=p.generation)
  ) THEN RAISE EXCEPTION 'stale edit principal'; END IF;
  IF c.action IN ('beginEdit','sendOTP') THEN
   IF NEW.stage<>'challenge' OR (c.action='beginEdit')<>(NEW.version=1) OR c.denied OR NEW.proof_op IS NOT NULL
    OR c.issue_ref IS DISTINCT FROM k.challenge_id OR c.issue_flow<>k.flow_id OR c.issue_target<>k.destination_ref
    OR c.issue_channel<>k.channel OR c.issue_purpose<>k.purpose OR c.issued_at<>k.issued_at
    OR c.issue_expires<>k.expires_at OR c.issue_retry<>k.retry_at OR k.state<>'queued'
    OR (c.action='beginEdit' AND NOT EXISTS (SELECT FROM authority.spent_pin s WHERE s.environment=c.environment
       AND s.claim_id=c.claim_id AND s.consumed_at BETWEEN c.admitted_at AND c.finalized_at))
   THEN RAISE EXCEPTION 'incomplete edit issuance'; END IF;
  ELSIF c.action='checkOTP' THEN
   IF (c.denied AND (NEW.stage<>'challenge' OR k.state<>'ready'))
    OR (NOT c.denied AND (NEW.stage<>'authorized' OR k.state<>'consumed')) OR NOT EXISTS (
      SELECT FROM otp.proof v WHERE v.environment=c.environment AND v.operation_id=NEW.proof_op
      AND v.challenge_id=k.challenge_id AND v.matched<>c.denied AND v.xmin=pg_current_xact_id()::xid
      AND v.consumed_at BETWEEN c.admitted_at AND c.finalized_at)
    OR (NOT c.denied AND NOT EXISTS (
      SELECT FROM authority.edit_authorization x WHERE x.environment=NEW.environment AND x.flow_id=NEW.flow_id
      AND x.version=NEW.version AND x.issued_by=NEW.claim_id AND x.proof_op=NEW.proof_op
      AND x.owner_revision=NEW.owner_revision AND x.account_version=NEW.account_version AND x.consumed_by IS NULL))
   THEN RAISE EXCEPTION 'incomplete edit verification'; END IF;
  ELSIF c.action='changeIdentity' THEN
   IF c.denied OR NEW.stage<>'committed' OR k.state<>'consumed' OR NOT EXISTS (
      SELECT FROM authority.edit_authorization x JOIN authority.edit_event e
      ON e.environment=x.environment AND e.claim_id=x.consumed_by
      WHERE x.environment=NEW.environment AND x.flow_id=NEW.flow_id AND x.version+1=NEW.version
      AND x.consumed_by=c.claim_id AND x.owner_revision=NEW.owner_revision AND x.account_version=NEW.account_version
      AND x.xmin=pg_current_xact_id()::xid)
    OR (k.purpose IN ('change_open','change_erase') AND EXISTS (
      SELECT FROM authority.lease l WHERE l.environment=NEW.environment AND l.account_id=NEW.account_id
      AND l.generation=NEW.generation AND l.revoked_at IS NULL))
   THEN RAISE EXCEPTION 'incomplete edit commit'; END IF;
  ELSE RAISE EXCEPTION 'unexpected edit action';
  END IF;
 END IF;
 at_time:=clock_timestamp();
 IF NEW.until_at<=at_time OR c.finalized_at>at_time OR
    (NEW.stage<>'cancelled' AND (at_time<NEW.challenge_issued OR at_time>=NEW.challenge_expires))
 THEN RAISE EXCEPTION 'edit authority expired'; END IF;
 RETURN NULL;
END;
$$;
CREATE CONSTRAINT TRIGGER edit_commit_deadline AFTER INSERT OR UPDATE ON authority.edit_grant
 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION authority.edit_deadline();

-- A flow's encrypted body alone cannot identify an edit. Check the two
-- directions separately. Shared flow writers perform just the key probe.
-- The edit-only claim trigger below catches a missing first companion.
CREATE FUNCTION authority.edit_pair() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
 IF NOT EXISTS (SELECT 1 FROM authority.edit_grant
    WHERE environment=NEW.environment AND flow_id=NEW.flow_id) THEN
  RETURN NULL;
 END IF;
 IF NOT EXISTS (SELECT 1 FROM authority.edit_grant h
    WHERE h.environment=NEW.environment AND h.flow_id=NEW.flow_id
    AND h.version=NEW.version AND NEW.terminal=(h.stage IN ('committed','cancelled')))
 THEN RAISE EXCEPTION 'unpaired edit flow'; END IF;
 RETURN NULL;
END;
$$;
CREATE CONSTRAINT TRIGGER edit_flow_pair AFTER INSERT OR UPDATE ON authority.entry_flow
 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION authority.edit_pair();

-- Claim admission, issue binding and receipt finalization are separate writes.
-- Always inspect the final claim image. Restrict dispatch to edit actions so
-- login, enrollment and QR claims never consult the private edit tables.
CREATE FUNCTION authority.edit_claim_pair() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
 IF NOT EXISTS (
  SELECT 1 FROM authority.entry_claim a
  JOIN authority.edit_grant h ON h.environment=a.environment AND h.claim_id=a.claim_id
  JOIN authority.entry_flow f ON f.environment=h.environment AND f.flow_id=h.flow_id
  WHERE a.environment=NEW.environment AND a.claim_id=NEW.claim_id AND a.action=NEW.action
  AND a.device=h.device AND a.installation=h.installation AND a.admitted_tx=pg_current_xact_id()
  AND a.finalized_at IS NOT NULL AND NOT a.denied AND f.version=h.version
  AND a.finalized_at<h.until_at AND h.until_at>clock_timestamp()
  AND ((a.action='changeIdentity' AND h.stage='committed' AND f.terminal AND a.issue_ref IS NULL)
    OR (a.action IN ('beginEdit','sendOTP') AND h.stage='challenge' AND NOT f.terminal
       AND a.issue_purpose IN ('change_phone','change_email','change_open','change_erase')
       AND a.issue_flow=h.flow_id AND a.issue_ref=h.challenge_id
       AND (a.action='beginEdit')=(h.version=1)))
 ) THEN RAISE EXCEPTION 'unpaired edit claim'; END IF;
 RETURN NULL;
END;
$$;
CREATE CONSTRAINT TRIGGER edit_claim_pair AFTER INSERT OR UPDATE ON authority.entry_claim
 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
 WHEN (NEW.action IN ('beginEdit','changeIdentity') OR
       (NEW.action='sendOTP' AND NEW.issue_purpose IN ('change_phone','change_email','change_open','change_erase')))
 EXECUTE FUNCTION authority.edit_claim_pair();
REVOKE ALL ON TABLE authority.edit_grant,authority.edit_authorization,authority.edit_event FROM PUBLIC;
REVOKE ALL ON FUNCTION authority.edit_deadline(),authority.edit_terminal(),authority.edit_pair(),authority.edit_claim_pair() FROM PUBLIC;
