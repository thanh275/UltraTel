package restart

import (
	"crypto/sha256"
	"encoding/json"
	"sort"
	"time"

	a "ultratel.local/chat/internal/access"
	c "ultratel.local/chat/internal/chatcore"
	d "ultratel.local/chat/internal/devices"
)

// finish writes the authenticated immutable result once. The receipt
// reference is generated once and can only be resolved by a new authorized
// read. Neither the operation nor the issued session is a receipt reference.
func (t *sqlRestartTx) finish(record RecoveryRecord) error {
	ctx, tx, auth := t.ctx, t.tx, t.auth
	if !t.valid(record.Original) || t.readOnly || t.done || !t.authorized || !t.verified || !t.looked ||
		record.State != "committed" && auth.valid(ctx, tx, auth.Pin) != nil {
		return c.Denied
	}
	result := restartResult{Record: record}
	var ref any
	switch record.State {
	case "committed":
		if !validOrderedResult(record.Original, orderedResult{orderedCommitted, record.Original, record.Receipt}) {
			return c.Stale
		}
		id, err := c.NewEventID()
		if err != nil {
			return c.Unavailable
		}
		result.Reference = id
		ref = id
	case "stopped":
		if record.Receipt != (a.Receipt{}) {
			return c.Stale
		}
	default:
		return c.Denied
	}
	sealed, err := auth.protect(ctx, "result", result)
	if err != nil {
		return err
	}
	t.terminal = terminalProof{record.State, result.Reference, sha256.Sum256(sealed)}
	const q = `INSERT INTO authority.restart_terminal(environment,claim_id,state,receipt_ref,sealed)
 SELECT environment,claim_id,$3,$4,$5 FROM authority.restart_intent
 WHERE environment=$1 AND claim_id=$2 AND phase='consumed' AND consumed_digest IS NOT NULL`
	if err := one(ctx, tx, q, auth.Environment, auth.ClaimID, record.State, ref, sealed); err != nil {
		return err
	}
	got, err := auth.lookup(ctx, tx, auth.Pin)
	// The retiring command advances D1. Its exact successor is provable
	// only after the fence, operation and sealed terminal all exist.
	if err != nil || got != result || auth.valid(ctx, tx, auth.Pin) != nil || !t.valid(record.Original) {
		return c.Unavailable
	}
	return nil
}

// StopLocked invalidates only the session bound to the original issuance.
// An installation that has since acquired another session is never targeted.
func (t *sqlRestartTx) StopLocked(req a.Request, current a.Scope) error {
	if !t.valid(req) || t.order == nil || t.order.Current != current || t.readOnly || t.done || t.plan != nil || t.order.Remote != "unordered" {
		return c.Denied
	}
	ctx, tx, auth := t.ctx, t.tx, t.auth
	// The ordered observation owns the freeze. Never recapture a deadline
	// after the supervisor or an origin callback has run.
	fence := t.stop
	if fence == nil || fence.confirmed || fence.scope != current {
		return c.Stale
	}
	var sealed []byte
	if tx.QueryRowContext(ctx, `SELECT sealed FROM authority.restart_intent WHERE environment=$1 AND claim_id=$2 AND phase='consumed' FOR UPDATE`, auth.Environment, auth.ClaimID).Scan(&sealed) != nil {
		return c.Denied
	}
	var origin restartOrigin
	if auth.decode(ctx, "origin", sealed, &origin) != nil || origin.Original != req || origin.Issued != auth.Pin.Issued || origin.Installation != auth.Pin.Installation || origin.Authority != auth.Pin.Authority {
		return c.Denied
	}
	m := fence.want.Machines[current.Device]
	fence.life.bound = origin.BoundSession != ""
	if fence.life.bound && m.Session == "" {
		return c.Stale
	}
	if err := fence.check(t); err != nil {
		return err
	}
	if fence.life.bound && m.Session == origin.BoundSession {
		old := d.Ticket{Scope: current, Session: m.Session, Epoch: m.Epoch}
		if !fence.want.Current(old) ||
			t.services.StopHandle(ctx, tx, auth.Pin, old) != nil || fence.check(t) != nil ||
			auth.Registry.RetireLeases(ctx, tx, old) != nil || fence.check(t) != nil {
			return c.Unavailable
		}
		digest := sha256.Sum256([]byte(m.Session))
		const stop = `UPDATE authority.device SET revoked=true,unlocked=false,session_digest=NULL,device_epoch=device_epoch+1,revision=revision+1
 WHERE environment=$1 AND account_id=$2 AND generation=$3 AND device_id=$4 AND device_epoch=$5 AND pin_epoch=$6
 AND revision=$7 AND session_digest=$8 AND remote_locked AND NOT revoked
 AND valid_until=$9 AND clock_timestamp()<$9`
		if err := one(ctx, tx, stop, auth.Environment, current.Account, current.Generation, m.ID, m.Epoch, current.PinEpoch, m.Revision, digest[:], fence.life.until); err != nil {
			return err
		}
		fence.retire()
		if err := auth.Registry.Save(ctx, tx, current, t.version, fence.want.Copy()); err != nil {
			return err
		}
		if err := one(ctx, tx, `UPDATE d1.accounts SET version=version+1,devices=devices-1
 WHERE id=$1 AND generation=$2 AND version=$3 AND status='active' AND devices>0`, current.Account, current.Generation, t.accountVersion); err != nil {
			return err
		}
	}
	// Before sealing the terminal, authenticate the actual persisted
	// successor, even if the encoder returned bytes without an error.
	if err := fence.check(t); err != nil {
		return err
	}
	if err := t.finish(RecoveryRecord{Original: req, State: "stopped"}); err != nil {
		return err
	}
	// Authenticate the actual stored successor after both finish callbacks.
	// Carry the independently derived expectation to the transaction owner.
	if err := fence.check(t); err != nil {
		return err
	}
	fence.confirmed = true
	t.done = true
	return nil
}

func (t *sqlRestartTx) retire(plan Plan) (string, error) {
	ctx, tx, env := t.ctx, t.tx, t.auth.Environment
	k := plan.Old
	if err := one(ctx, tx, `UPDATE d1.control SET revision=revision+1 WHERE singleton AND environment=$1 AND revision=$2`, env, t.policy); err != nil {
		return "", err
	}
	var index string
	if tx.QueryRowContext(ctx, `SELECT phone_index FROM d1.accounts WHERE id=$1 AND generation=$2 AND status='active'
 AND version=$3 AND epoch=$4 AND username=$5 AND label=$6 FOR UPDATE`,
		k.ID, k.Generation, t.accountVersion, t.accountEpoch, plan.Profile.Username, plan.Profile.Name).Scan(&index) != nil || index == "" || index != t.phoneIndex {
		return "", c.Stale
	}
	if err := one(ctx, tx, `UPDATE d1.accounts SET status='terminated',version=version+1,epoch=epoch+1,devices=0,
 label='',username='',phone_index='',quota_bytes=NULL WHERE id=$1 AND generation=$2 AND version=$3 AND epoch=$4 AND status='active'`,
		k.ID, k.Generation, t.accountVersion, t.accountEpoch); err != nil {
		return "", err
	}
	if err := one(ctx, tx, `INSERT INTO authority.retired(environment,account_id,generation,policy_revision,account_epoch)
 VALUES($1,$2,$3,$4,$5)`, env, k.ID, k.Generation, t.policy+1, t.accountEpoch+1); err != nil {
		return "", err
	}
	if err := one(ctx, tx, `UPDATE authority.official SET active=false,revision=revision+1
 WHERE environment=$1 AND account_id=$2 AND generation=$3 AND active`, env, k.ID, k.Generation); err != nil {
		return "", err
	}
	const revoke = `UPDATE authority.device SET revoked=true,unlocked=false,session_digest=NULL,device_epoch=device_epoch+1,revision=revision+1
 WHERE environment=$1 AND account_id=$2 AND generation=$3 AND NOT revoked`
	if _, err := tx.ExecContext(ctx, revoke, env, k.ID, k.Generation); err != nil {
		return "", c.Unavailable
	}
	if _, err := tx.ExecContext(ctx, `UPDATE authority.lease SET revoked_at=$4 WHERE environment=$1 AND account_id=$2 AND generation=$3 AND revoked_at IS NULL`,
		env, k.ID, k.Generation, t.policy+1); err != nil {
		return "", c.Unavailable
	}
	if _, err := tx.ExecContext(ctx, `UPDATE m2.object_grants SET revoked=true WHERE owner_id=$1 AND generation=$2 AND NOT revoked`, k.ID, k.Generation); err != nil {
		return "", c.Unavailable
	}
	for _, id := range plan.Revoked {
		old := t.order.State.Registry.Machines[id]
		if id == "" || old.ID != id {
			return "", c.Stale
		}
		if old.Session == "" {
			continue
		}
		// Same ticket digest used by alerts.TargetRows. No raw handle leaves tx.
		raw, err := json.Marshal(d.Ticket{Scope: t.order.State.Registry.Scope(id), Session: old.Session, Epoch: old.Epoch})
		if err != nil {
			return "", c.Unavailable
		}
		digest := sha256.Sum256(raw)
		clear(raw)
		if _, err := tx.ExecContext(ctx, `UPDATE m2.alert_targets SET handle='',revision=revision+1 WHERE environment=$1 AND ticket_digest=$2 AND handle<>''`, env, digest[:]); err != nil {
			return "", c.Unavailable
		}
	}
	var clean bool
	const check = `SELECT NOT EXISTS(SELECT FROM authority.device WHERE environment=$1 AND account_id=$2 AND generation=$3
 AND (NOT revoked OR unlocked OR session_digest IS NOT NULL))
 AND NOT EXISTS(SELECT FROM authority.lease WHERE environment=$1 AND account_id=$2 AND generation=$3 AND revoked_at IS NULL)
 AND NOT EXISTS(SELECT FROM m2.object_grants WHERE owner_id=$2 AND generation=$3 AND NOT revoked)`
	if tx.QueryRowContext(ctx, check, env, k.ID, k.Generation).Scan(&clean) != nil || !clean {
		return "", c.Unavailable
	}
	return index, nil
}

func (t *sqlRestartTx) provision(plan Plan, index string) error {
	ctx, tx, auth := t.ctx, t.tx, t.auth
	s := plan.Rotation.New
	reg, m, count, err := successorImage(&plan)
	if err != nil {
		return err
	}
	until := t.inventory.Until.UTC().Truncate(time.Microsecond)
	var digest any
	if count == 1 {
		if !reg.Authorize(plan.Ticket, t.inventoryTime()) {
			return c.Denied
		}
		sum := sha256.Sum256([]byte(plan.Ticket.Session))
		digest = sum[:]
	}
	const account = `INSERT INTO d1.accounts(id,generation,version,epoch,status,label,username,phone_index,registered,devices)
 SELECT $1,$2,1,1,'active',$3,$4,$5,clock_timestamp(),$6
 WHERE NOT EXISTS(SELECT FROM authority.retired WHERE environment=$7 AND account_id=$1)`
	if err := one(ctx, tx, account, s.Account, s.Generation, plan.Profile.Name, plan.Profile.Username, index, count, auth.Environment); err != nil {
		return err
	}
	if err := one(ctx, tx, `INSERT INTO authority.principal(environment,account_id,generation,pin_epoch,revision)
 VALUES($1,$2,$3,$4,1)`, auth.Environment, s.Account, s.Generation, s.PinEpoch); err != nil {
		return err
	}
	const machine = `INSERT INTO authority.device(environment,account_id,generation,device_id,session_digest,platform,device_epoch,pin_epoch,
 issued_epoch,revision,remote_locked,revoked,unlocked,failures,valid_until)
 SELECT $1,$2,$3,$4,$5,$6,1,$7,1,1,$8,$9,$10,0,$11 WHERE $11::timestamptz>clock_timestamp()`
	if err := one(ctx, tx, machine, auth.Environment, s.Account, s.Generation, s.Device, digest, m.Info.Platform, s.PinEpoch, m.Remote, m.Revoked, m.Unlocked, until); err != nil {
		return err
	}
	if err := one(ctx, tx, `INSERT INTO authority.official(environment,account_id,generation,room_id,revision,active,history_floor,cleared,cutover)
 VALUES($1,$2,$3,$4,1,true,0,0,$5)`, auth.Environment, s.Account, s.Generation, t.inventory.Official, plan.Receipt.CutoverSeq); err != nil {
		return err
	}
	const installation = `INSERT INTO authority.known_installation(environment,account_id,generation,installation,device_id)
 SELECT environment,$5,$6,installation,device_id FROM authority.known_installation
 WHERE environment=$1 AND account_id=$2 AND generation=$3 AND installation=$4 AND device_id=$7`
	if err := one(ctx, tx, installation, auth.Environment, plan.Old.ID, plan.Old.Generation, auth.Pin.Installation, s.Account, s.Generation, s.Device); err != nil {
		return err
	}
	if err := auth.Registry.BootstrapRestart(ctx, tx, t.order.Current, reg, plan.Ticket); err != nil {
		return err
	}
	if t.services.BindHandles(ctx, tx, auth.Pin, t.order.State.Registry.Copy(), reg.Copy(), plan.Ticket, until) != nil {
		return c.Unavailable
	}
	if count == 1 {
		if _, err := auth.Registry.CheckTicket(ctx, tx, reg, plan.Ticket); err != nil {
			return err
		}
	}
	return nil
}

func (t *sqlRestartTx) inventoryTime() time.Time {
	return t.plan.Registry.Machines[t.order.Current.Device].Info.LoginAt
}

func (t *sqlRestartTx) publish(plan Plan) error {
	ctx, tx, auth := t.ctx, t.tx, t.auth
	source, err := c.NewEventID()
	if err != nil {
		return c.Unavailable
	}
	const operation = `INSERT INTO m2.operations(owner_id,generation,operation_id,kind,resource,binding,event_id,subject,item_seq,revision,committed_at)
 VALUES($1,$2,$3,'account.restarted',$1,$4,$5,$1,$6,$7,clock_timestamp())`
	if err = one(ctx, tx, operation, plan.Old.ID, plan.Old.Generation, auth.ClaimID, auth.ClaimID, source, plan.Receipt.CutoverSeq, t.policy+1); err != nil {
		return err
	}
	changes := append([]c.Change(nil), plan.PeerChanges...)
	sort.Slice(changes, func(i, j int) bool {
		a, b := changes[i], changes[j]
		if a.Audience.ID != b.Audience.ID {
			return a.Audience.ID < b.Audience.ID
		}
		if a.Audience.Generation != b.Audience.Generation {
			return a.Audience.Generation < b.Audience.Generation
		}
		return a.Room < b.Room
	})
	for _, change := range changes {
		k := change.Audience
		if !k.Valid() || change.Scope != "viewer" || change.Subject != change.Room || change.Room == "" || change.Revision == 0 ||
			change.Kind != "peer.restarted" && change.Kind != "inbox.changed" {
			return c.Stale
		}
		id, err := c.NewEventID()
		if err != nil {
			return c.Unavailable
		}
		var seq uint64
		const increment = `INSERT INTO m2.streams AS x(owner_id,generation,through) VALUES($1,$2,1)
   ON CONFLICT(owner_id,generation) DO UPDATE SET through=x.through+1 RETURNING through`
		if tx.QueryRowContext(ctx, increment, k.ID, k.Generation).Scan(&seq) != nil || seq == 0 {
			return c.Unavailable
		}
		const appendEvent = `INSERT INTO m2.changes(owner_id,generation,seq,event_id,source_event,kind,room,subject,revision,message_seq)
  VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,0)`
		if err = one(ctx, tx, appendEvent, k.ID, k.Generation, seq, id, source, change.Kind, change.Room, change.Subject, change.Revision); err != nil {
			return err
		}
	}
	return nil
}

func (t *sqlRestartTx) apply(plan Plan) error {
	ctx, tx, auth := t.ctx, t.tx, t.auth
	if len(plan.Departures) != len(t.inventory.Groups) || len(plan.Routes) != len(t.inventory.Direct) || len(plan.PeerChanges) != len(plan.Routes) ||
		plan.Receipt.NewGeneration > 9007199254740991 || plan.Receipt.CutoverSeq == 0 || plan.Receipt.CutoverSeq > 9007199254740991 {
		return c.Stale
	}
	if auth.valid(ctx, tx, auth.Pin) != nil {
		return c.Denied
	}
	index, err := t.retire(plan)
	if err != nil {
		return err
	}
	if err = t.provision(plan, index); err != nil {
		return err
	}
	if t.services.WriteProfile(ctx, tx, t.inventory.Profile, plan.Profile, plan.Consent) != nil {
		return c.Unavailable
	}
	for n, route := range plan.Routes {
		if t.services.WriteRoom(ctx, tx, t.inventory.Direct[n], route) != nil {
			return c.Unavailable
		}
	}
	for n, departure := range plan.Departures {
		if t.services.WriteGroup(ctx, tx, t.inventory.Groups[n], departure) != nil {
			return c.Unavailable
		}
	}
	for _, effect := range plan.Purge {
		if effect.Retired != plan.Old || effect.Through != plan.Receipt.CutoverSeq || t.services.RetireDomain(ctx, tx, effect) != nil {
			return c.Unavailable
		}
		id, err := c.NewEventID()
		if err != nil {
			return c.Unavailable
		}
		if err := one(ctx, tx, `INSERT INTO authority.restart_effect(environment,claim_id,domain,event_id,through)
  VALUES($1,$2,$3,$4,$5)`, auth.Environment, auth.ClaimID, effect.Domain, id, effect.Through); err != nil {
			return err
		}
	}
	if err = t.publish(plan); err != nil {
		return err
	}
	var now time.Time
	if tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now) != nil || now.Before(t.inventoryTime()) || !now.Before(t.inventory.Until) {
		return c.Stale
	}
	return t.finish(RecoveryRecord{Original: auth.Pin.Original, State: "committed", Receipt: plan.Receipt})
}
