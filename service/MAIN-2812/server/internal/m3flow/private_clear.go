package m3flow

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"reflect"
	"strconv"
	"strings"
	"time"

	c "ultratel.local/chat/internal/chatcore"
	p "ultratel.local/chat/internal/profile"
	r "ultratel.local/chat/internal/retention"
)

type roomClear struct {
	host           *PrivateMessages
	ctx            context.Context
	tx             *sql.Tx
	read           *messageRead
	prior          c.Room
	through        uint64
	event          string
	started, spent bool
}
type clearWork struct {
	Actor                  c.Key
	Event, Binding         string
	Accepted               time.Time
	Scope, Audience, State [32]byte
	Plan                   r.Clean
}

func (v *PrivateMessages) openClear(ctx context.Context, tx *sql.Tx) (ClearDomain, error) {
	if tx == nil || !v.active(ctx, v.base.Load()) {
		return nil, c.Unavailable
	}
	return &roomClear{host: v, ctx: ctx, tx: tx}, nil
}
func (w *roomClear) ResolveClear(a c.Actor, id string) (p.Directory, c.Room, uint64, string, error) {
	fail := func(err error) (p.Directory, c.Room, uint64, string, error) {
		return p.Directory{}, c.Room{}, 0, "", err
	}
	if w.started || !privateRouteID.MatchString(id) {
		return fail(c.Invalid)
	}
	w.started = true
	reader, err := w.host.reader(w.ctx, w.tx, a)
	if err != nil {
		return fail(err)
	}
	x, err := reader.content(a, id, "text")
	if err != nil {
		return fail(err)
	}
	event, err := c.NewEventID()
	if err != nil {
		return fail(err)
	}
	if err = reader.final(); err != nil {
		return fail(err)
	}
	w.prior = x.Room
	w.prior.Members = maps.Clone(x.Room.Members)
	w.event, w.through, w.read = event, x.Through, reader
	return x.Directory, x.Room, x.Through, event, nil
}

func clearBinding(t r.Tombstone) (string, error) {
	// Same canonical shape as CommitClear.
	digest, err := messageDigest(struct {
		Room    string
		Version uint64
		Scope   string
		Drop    bool
	}{t.Room, t.Revision - 1, t.Scope, t.DropRow})
	return hex.EncodeToString(digest[:]), err
}
func clearScope(env string, a c.Actor) [32]byte {
	t := a.Ticket
	return sha256.Sum256([]byte(fmt.Sprintf("room-clear-v1:%x:%x:%d:%x:%d:%d:%x", env, a.Key().ID, a.Key().Generation, t.Scope.Device,
		t.Epoch, t.Scope.PinEpoch, sha256.Sum256([]byte(t.Session)))))
}
func clearAudience(x RoomContent, only c.Key) [32]byte {
	var list []string
	for _, k := range orderedRoomKeys(x.Room.Members) {
		if _, active := x.Room.Seat(k); active && (!only.Valid() || only == k) && x.Directory.Live(k) {
			list = append(list, k.ID+":"+strconv.FormatUint(k.Generation, 10))
		}
	}
	return sha256.Sum256([]byte(strings.Join(list, ",")))
}

// Persist both representations of a group with one CAS. Its private
// change occupies a new sequence, while the tombstone covers only the
// previously authenticated high-water mark. No membership or key rotation.
func (w *roomClear) save(next c.Room) ([32]byte, error) {
	var none [32]byte
	v, a := w.read.service.rooms, w.read.actor
	old, err := v.lock(w.ctx, w.tx, w.prior.ID)
	if err != nil {
		return none, err
	}
	if old.room.Version != w.prior.Version || old.head != w.through {
		return none, c.Stale
	}
	seq, err := old.nextSeq(w.ctx, w.tx)
	if err != nil {
		return none, err
	}
	state := old
	state.room = next
	if old.route != nil {
		route := *old.route
		route.Room = next
		state.route = &route
	}
	if next.Kind == c.Group {
		g := old.group.value
		g.Version, g.Last = next.Version, seq
		g.Members = maps.Clone(g.Members)
		for k, seat := range next.Members {
			member, ok := g.Members[k]
			if !ok {
				return none, c.Stale
			}
			member.Cleared = seat.ClearedThrough
			g.Members[k] = member
		}
		if !reflect.DeepEqual(g.Room("text", a.At), next) {
			return none, c.Stale
		}
		state.group.value, state.head = g, seq
		writer := groupWrite{ctx: w.ctx, tx: w.tx, old: old}
		if err = writer.metadata(state); err != nil {
			return none, err
		}
	}
	if err = v.save(w.ctx, w.tx, old, state); err != nil {
		return none, err
	}
	check, err := v.lock(w.ctx, w.tx, next.ID)
	if err != nil {
		return none, err
	}
	if next.Kind == c.Group {
		if !reflect.DeepEqual(check.group.value, state.group.value) || check.group.metadata != old.group.metadata+1 ||
			!reflect.DeepEqual(check.group.packages, state.group.packages) || check.group.label != state.group.label {
			return none, c.Stale
		}
		check.room = check.group.value.Room("text", a.At)
	}
	if check.head != state.head || check.policy != old.policy || !reflect.DeepEqual(check.room, next) || !reflect.DeepEqual(check.route, state.route) {
		return none, c.Stale
	}
	var digest []byte
	if w.tx.QueryRowContext(w.ctx, `SELECT sha256(sealed) FROM authority.room WHERE environment=$1 AND room_id=$2 AND revision=$3
 AND head=$4 AND xmin=pg_current_xact_id()::xid`, v.Environment, next.ID, next.Version, state.head).Scan(&digest) != nil || len(digest) != 32 {
		return none, c.Stale
	}
	return [32]byte(digest), nil
}

func (w *roomClear) invalidate(clean r.Clean) error {
	t := clean.Marker
	v := w.read.service.rooms
	revision, err := v.control(w.ctx, w.tx)
	if err != nil {
		return err
	}
	if err = dropRoomDrafts(w.ctx, w.tx, t.Room, t.Viewer); err != nil {
		return err
	}
	args := []any{v.Environment, t.Room, t.Scope, t.Viewer.ID, t.Viewer.Generation}
	// Existing object grants, reference rows and quota charges are owned
	// solely by clearCommitTx.releaseCharges. Only retire other dependent
	// rights here, with the exact viewer restriction on a self clear.
	for _, q := range []string{
		`UPDATE authority.private_read SET retired_at=clock_timestamp()
 WHERE environment=$1 AND room_id=$2 AND retired_at IS NULL AND ($3='all' OR (owner_id=$4 AND generation=$5))`,
		`WITH removed AS (
 UPDATE authority.message_material SET revoked=true,sealed=NULL
 WHERE environment=$1 AND room=$2 AND related_id<>'' AND accepted_at IS NULL AND NOT revoked
 AND ($3='all' OR (owner_id=$4 AND generation=$5))
 RETURNING ref,quote_ref,owner_id,generation,scope_hash)
 UPDATE m2.reference_leases l SET revoked=true FROM removed m WHERE l.room=$2
 AND l.owner_id=m.owner_id AND l.generation=m.generation AND l.scope_hash=m.scope_hash
 AND ((l.ref=m.ref AND l.purpose='message') OR (l.ref=m.quote_ref AND l.purpose='quote')) AND NOT l.revoked`,
	} {
		if _, err = w.tx.ExecContext(w.ctx, q, args...); err != nil {
			return c.Unavailable
		}
	}
	if _, err = w.tx.ExecContext(w.ctx, `UPDATE authority.lease SET revoked_at=$6
 WHERE environment=$1 AND room_id=$2 AND revoked_at IS NULL AND domain IN ('sync','media')
 AND ($3='all' OR (account_id=$4 AND generation=$5))`, append(args, revision)...); err != nil {
		return c.Unavailable
	}
	return w.read.final()
}

func (w *roomClear) StoreClear(next c.Room, clean r.Clean) error {
	if w.spent || w.read == nil {
		return c.Stale
	}
	w.spent = true
	u := w.read
	a, t := u.actor, clean.Marker
	x, err := u.content(a, w.prior.ID, "text")
	if err != nil {
		return err
	}
	if x.Through != w.through || !reflect.DeepEqual(x.Room, w.prior) {
		return c.Stale
	}
	// A replacement identity has no authority over the predecessor's history.
	if t.Scope == "all" && x.Route != nil {
		return c.Denied
	}
	want, plan, err := r.ClearHistory(a, x.Room, x.Room.Version, x.Through, t.Scope, t.DropRow)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(want, next) || !reflect.DeepEqual(clean, plan) {
		return c.Denied
	}
	state, err := w.save(want)
	if err != nil {
		return err
	}
	if err = w.invalidate(plan); err != nil {
		return err
	}
	binding, err := clearBinding(t)
	if err != nil {
		return err
	}
	env := u.service.rooms.Environment
	work := clearWork{a.Key(), w.event, binding, a.At.UTC().Truncate(time.Microsecond), clearScope(env, a), clearAudience(x, t.Viewer), state, plan}
	sealed, err := u.service.vault.protect(w.ctx, u.service.aad("room-clear", []any{t.Room, t.Revision, w.event}), work)
	if err != nil {
		return err
	}
	const insert = `INSERT INTO authority.room_clear(environment,room_id,revision,through,event_id,owner_id,generation,
 scope_hash,device_revision,visibility,drop_row,binding,audience,state_hash,sealed,accepted_at)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)`
	if err = roomExec(w.ctx, w.tx, insert, env, t.Room, t.Revision, t.Through, w.event, a.Key().ID, a.Key().Generation,
		work.Scope[:], a.Registry.Machines[a.Ticket.Scope.Device].Revision, t.Scope, t.DropRow, binding, work.Audience[:], state[:], sealed, work.Accepted); err != nil {
		return err
	}
	if next.Kind == c.Group && t.Scope == "all" {
		raw, err := json.Marshal(plan.Invalidate)
		if err != nil {
			return c.Stale
		}
		if err = roomExec(w.ctx, w.tx, `INSERT INTO authority.group_clear(environment,room_id,revision,through,work,clear_event)
 VALUES($1,$2,$3,$4,$5::jsonb,$6)`, env, t.Room, t.Revision, t.Through, string(raw), w.event); err != nil {
			return err
		}
	}
	return u.final()
}

func (v *PrivateMessages) readClear(ctx context.Context, tx *sql.Tx, base *SQLBase, event, operation string) (clearWork, error) {
	var none, work clearWork
	var room, scope, binding string
	var rev, through uint64
	var owner c.Key
	var drop bool
	var at time.Time
	var sealed, subject, state, audience []byte
	const q = `SELECT w.room_id,w.revision,w.through,w.owner_id,w.generation,w.visibility,w.drop_row,w.accepted_at,
 w.sealed,w.scope_hash,w.state_hash,w.audience,w.binding
 FROM authority.room_clear w JOIN m2.operations o ON o.event_id=w.event_id
 AND o.kind='clearHistory' AND o.resource=w.room_id AND o.subject=w.room_id AND o.owner_id=w.owner_id
 AND o.generation=w.generation AND o.item_seq=w.through AND o.revision=w.revision
 AND o.committed_at=w.accepted_at AND o.binding=w.binding
 WHERE w.environment=$1 AND w.event_id=$2 AND ($3::text='' OR o.operation_id=$3)`
	if tx.QueryRowContext(ctx, q, base.rooms.Environment, event, operation).Scan(&room, &rev, &through, &owner.ID, &owner.Generation, &scope, &drop, &at, &sealed, &subject, &state, &audience, &binding) != nil ||
		len(subject) != 32 || len(state) != 32 || len(audience) != 32 || !roomKeyValid(owner) || rev < 2 {
		return none, c.Stale
	}
	if err := base.vault.reveal(ctx, base.aad("room-clear", []any{room, rev, event}), sealed, &work); err != nil {
		return none, err
	}
	t := work.Plan.Marker
	digest, err := clearBinding(t)
	if err != nil || !v.active(ctx, base) || work.Event != event || work.Actor != owner || work.Binding != binding || digest != binding ||
		!work.Accepted.Equal(at) || work.Scope != [32]byte(subject) || work.State != [32]byte(state) || work.Audience != [32]byte(audience) ||
		t.Room != room || t.Revision != rev || t.Scope != scope || t.Through != through || t.DropRow != drop || t.ID != "" || t.Reason != "clear" ||
		scope == "self" && t.Viewer != owner || scope == "all" && t.Viewer != (c.Key{}) || work.Plan.Reference != "" || len(work.Plan.Invalidate) == 0 {
		return none, c.Stale
	}
	return work, nil
}

// The existing replay authority still authenticates every operation.
// A replay of clearHistory also needs the original signed-in device and
// the still-current, exact cleared room, never a later membership.
func (v *PrivateMessages) CheckClearReplay(ctx context.Context, tx *sql.Tx, a c.Actor, receipt c.Receipt) error {
	if receipt.Command.Kind != "clearHistory" {
		return nil
	}
	if receipt.Command.ID == "" || receipt.EventID == "" {
		return c.Denied
	}
	u, err := v.reader(ctx, tx, a)
	if err != nil {
		return err
	}
	work, err := v.readClear(ctx, tx, u.service, receipt.EventID, receipt.Command.ID)
	if err != nil {
		return err
	}
	t := work.Plan.Marker
	if receipt.Command.Actor != a.Key() || work.Actor != a.Key() || receipt.Command.Resource != t.Room || receipt.Subject != t.Room ||
		receipt.Seq != t.Through || receipt.Revision != t.Revision || !receipt.At.Equal(work.Accepted) ||
		receipt.Command.ContentBinding != work.Binding || clearScope(u.service.rooms.Environment, a) != work.Scope {
		return c.Denied
	}
	x, err := u.content(a, t.Room, "text")
	if err != nil {
		return err
	}
	if x.Room.Version != t.Revision || x.Room.Members[a.Key()].ClearedThrough != t.Through {
		return c.Stale
	}
	return u.final()
}

// For the local cleanup worker only. Stage the complete invalidation plan
// in this transaction, with no external effect. The caller rolls back on
// error. A retired actor has no session authority to recover here.
func (v *PrivateMessages) ApplyRoomClear(ctx context.Context, tx *sql.Tx, stage func(context.Context, *sql.Tx, r.Clean) error) (bool, error) {
	base := v.base.Load()
	if tx == nil || stage == nil || !v.active(ctx, base) {
		return false, c.Unavailable
	}
	var event string
	// The cleanup principal cannot read D1. The original serializable
	// insert already joined D1 in the constrained clear trigger. Consume
	// only committed staging work under the same enforced trigger.
	const writable = `SELECT current_setting('transaction_isolation')='serializable'
 AND current_setting('transaction_read_only')='off'
 AND current_setting('session_replication_role')='origin' AND NOT pg_is_in_recovery()
 AND has_table_privilege('authority.room_clear','SELECT')
 AND has_table_privilege('m2.operations','SELECT')
 AND has_column_privilege('authority.room_clear','delivered_at','UPDATE')
 AND current_user=session_user
 AND EXISTS(SELECT FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
  WHERE n.nspname='d1' AND c.relname='control' AND c.relkind='r')
 AND EXISTS(SELECT FROM pg_catalog.pg_roles WHERE rolname=current_user AND rolcanlogin)
 AND NOT row_security_active('authority.room_clear'::regclass)
 AND NOT row_security_active('m2.operations'::regclass)
 AND NOT has_table_privilege('authority.room_clear','UPDATE')
 AND NOT has_any_column_privilege('m2.operations','UPDATE')
 AND NOT EXISTS (
  SELECT FROM pg_catalog.pg_roles r
  WHERE (r.rolname=current_user OR pg_has_role(current_user,r.oid,'MEMBER')) AND (
   r.rolsuper OR r.rolcreatedb OR r.rolcreaterole OR r.rolbypassrls OR r.rolreplication OR
   EXISTS(SELECT FROM pg_catalog.pg_namespace ns WHERE ns.nspname IN ('authority','m2','d1')
    AND (ns.nspowner=r.oid OR has_schema_privilege(r.oid,ns.oid,'CREATE,USAGE WITH GRANT OPTION')
      OR ns.nspname='d1' AND has_schema_privilege(r.oid,ns.oid,'USAGE'))) OR
   -- Resolve D1 only in the catalog. No schema access or D1 query is
   -- required to reject authority over any table, view or sequence.
   EXISTS(SELECT FROM pg_catalog.pg_class tab
    JOIN pg_catalog.pg_namespace ns ON ns.oid=tab.relnamespace
    WHERE ns.nspname='d1' AND tab.relkind IN ('r','p','f','v','m','S')
    AND CASE WHEN tab.relkind='S' THEN has_sequence_privilege(r.oid,tab.oid,'SELECT,USAGE,UPDATE') OR tab.relowner=r.oid ELSE true END
    AND (tab.relkind='S' OR tab.relowner=r.oid OR has_table_privilege(r.oid,tab.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
    OR has_any_column_privilege(r.oid,tab.oid,'SELECT,INSERT,UPDATE,REFERENCES')
    OR CASE WHEN current_setting('server_version_num')::integer>=170000
         THEN has_table_privilege(r.oid,tab.oid,'MAINTAIN') ELSE false END)) OR
   EXISTS(SELECT FROM pg_catalog.pg_proc f
    WHERE f.oid='authority.check_room_clear()'::regprocedure AND (f.proowner=r.oid OR has_function_privilege(r.oid,f.oid,'EXECUTE WITH GRANT OPTION'))) OR
   r.rolname IN ('pg_write_all_data','pg_maintain','pg_write_server_files','pg_read_server_files','pg_execute_server_program','pg_read_all_data') OR
   EXISTS(
    SELECT FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON c.relnamespace=n.oid
    WHERE c.oid IN ('authority.room_clear'::regclass,'authority.group_clear'::regclass,'m2.operations'::regclass) AND (
      c.relkind<>'r' OR c.relrowsecurity OR c.relforcerowsecurity OR c.relowner=r.oid OR n.nspowner=r.oid
      OR has_schema_privilege(r.oid,n.oid,'CREATE')
      OR (c.oid='authority.group_clear'::regclass
       AND (has_table_privilege(r.oid,c.oid,'SELECT') OR has_any_column_privilege(r.oid,c.oid,'SELECT')))
      OR has_table_privilege(r.oid,c.oid,'UPDATE,DELETE,TRUNCATE,TRIGGER,SELECT WITH GRANT OPTION')
      OR has_any_column_privilege(r.oid,c.oid,'INSERT,REFERENCES,UPDATE WITH GRANT OPTION,SELECT WITH GRANT OPTION')
      OR CASE WHEN current_setting('server_version_num')::integer>=170000
         THEN has_table_privilege(r.oid,c.oid,'MAINTAIN') ELSE false END
      OR EXISTS(SELECT FROM pg_catalog.pg_attribute a WHERE a.attrelid=c.oid AND a.attnum>0 AND NOT a.attisdropped
       AND (c.oid<>'authority.room_clear'::regclass OR a.attname<>'delivered_at')
       AND has_column_privilege(r.oid,c.oid,a.attnum,'UPDATE'))
    ))
  )
 )
 -- Private-room insertion, the one allowed acknowledgement and
 -- group-floor linkage must still have the pinned invoker function.
 AND (SELECT count(*)=2 FROM pg_catalog.pg_trigger t
 JOIN pg_catalog.pg_proc f ON f.oid=t.tgfoid
 JOIN pg_catalog.pg_language lang ON lang.oid=f.prolang
 WHERE ((t.tgrelid='authority.room_clear'::regclass AND t.tgname='confirm_room_clear' AND t.tgtype=21)
 OR (t.tgrelid='authority.group_clear'::regclass AND t.tgname='confirm_group_floor' AND t.tgtype=5))
 AND f.oid='authority.check_room_clear()'::regprocedure AND NOT f.prosecdef
 AND f.prorettype='pg_catalog.trigger'::regtype AND f.provolatile='v' AND lang.lanname='plpgsql'
 AND f.proconfig=ARRAY['search_path=pg_catalog']::text[]
 AND encode(sha256(convert_to(f.prosrc,'UTF8')),'hex')='87d92761488aaa3920522d3fe157d4a037260fd8ba11aed09ac9d4c675063a62'
 AND t.tgdeferrable AND t.tginitdeferred AND t.tgenabled IN ('O','A') AND t.tgconstraint<>0
 AND NOT t.tgisinternal AND t.tgqual IS NULL AND t.tgnargs=0 AND t.tgattr=''::int2vector)`
	var allowed bool
	if base.rooms.Environment != "staging" || tx.QueryRowContext(ctx, writable).Scan(&allowed) != nil || !allowed || !v.active(ctx, base) {
		return false, c.Denied
	}
	const q = `SELECT event_id FROM authority.room_clear WHERE environment=$1 AND delivered_at IS NULL
 AND xmin<>pg_current_xact_id()::xid AND accepted_at<=clock_timestamp()
 ORDER BY accepted_at,room_id,revision LIMIT 1 FOR UPDATE SKIP LOCKED`
	err := tx.QueryRowContext(ctx, q, base.rooms.Environment).Scan(&event)
	if err == sql.ErrNoRows && v.active(ctx, base) {
		return false, nil
	}
	if err != nil {
		return false, c.Unavailable
	}
	work, err := v.readClear(ctx, tx, base, event, "")
	if err != nil {
		return false, err
	}
	if work.Accepted.IsZero() || !v.active(ctx, base) || stage(ctx, tx, work.Plan) != nil || !v.active(ctx, base) {
		return false, c.Unavailable
	}
	if err = roomExec(ctx, tx, `UPDATE authority.room_clear SET delivered_at=clock_timestamp()
 WHERE environment=$1 AND event_id=$2 AND delivered_at IS NULL`, base.rooms.Environment, event); err != nil {
		return false, err
	}
	if !v.active(ctx, base) {
		return false, c.Unavailable
	}
	return true, nil
}
