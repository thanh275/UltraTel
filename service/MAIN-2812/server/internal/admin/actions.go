package admin

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"reflect"
	"time"

	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/quota"
	"ultratel.local/chat/internal/retention"
)

// Fences bridges to authoritative A3, group, call, media and retirement tables.
// No success unless changes and the deletion ledger fence commit with this tx.
// It must invalidate session/room grants and terminate only the offending ID.
type Fences interface {
	Restrict(context.Context, *sql.Tx, string, string, uint64, int64) error
	Verify(context.Context, *sql.Tx, string, string, uint64, int64) error
}
type Command struct {
	Action       string `json:"action"`
	Target       string `json:"target"`
	Expected     int64  `json:"expected"`
	Version      int64  `json:"version"`
	Reason       string `json:"reason"`
	Mode         string `json:"mode"`
	VI           string `json:"vi"`
	EN           string `json:"en"`
	Latest       string `json:"latest"`
	Minimum      string `json:"minimum"`
	URL          string `json:"url"`
	Until        string `json:"until"`
	Value        *int64 `json:"value"`
	Days         int    `json:"days"`
	Confirmation string `json:"confirmation"`
}
type Preview struct {
	ID           string    `json:"id"`
	Command      Command   `json:"command"`
	Count        int64     `json:"count"`
	Before       string    `json:"before"`
	After        string    `json:"after"`
	Confirmation string    `json:"confirmation"`
	Deadline     time.Time `json:"deadline"`
}
type Receipt struct {
	ID       string    `json:"id"`
	Action   string    `json:"action"`
	Target   string    `json:"target"`
	Revision int64     `json:"revision"`
	Outcome  string    `json:"outcome"`
	At       time.Time `json:"at"`
	Change   string    `json:"change"`
}
type effect struct {
	Preview
	Kind, Members string
	Generation    uint64
	Epoch         int64
	Next          config
}

func changed(r sql.Result, e error) error {
	if e != nil {
		return missing
	}
	n, e := r.RowsAffected()
	if e != nil || n != 1 {
		return conflict
	}
	return nil
}
func (x Command) valid() bool {
	if !token.MatchString(x.Target) || x.Expected <= 0 || x.Expected >= maxSafe || x.Version < 0 || x.Version >= maxSafe || !one(x.Reason, "abuse", "security", "operations", "review", "release", "capacity", "incident", "compliance") {
		return false
	}
	want := Command{Action: x.Action, Target: "system", Expected: x.Expected, Reason: x.Reason}
	switch x.Action {
	case "account.lock", "account.unlock", "account.revoke", "account.terminate", "group.lock", "group.unlock", "registration.approve", "registration.reject", "quota.clear", "quota.override", "notice.one":
		if x.Version == 0 {
			return false
		}
		want.Target = x.Target
		want.Version = x.Version
	case "release.set", "ttl.set":
		want.Target = x.Target
	case "notice.all", "registration.set", "maintenance.set", "quota.default", "backup.schedule", "backup.run":
	default:
		return false
	}
	switch x.Action {
	case "registration.set":
		want.Mode = x.Mode
	case "maintenance.set":
		want.Mode = x.Mode
		want.Until = x.Until
		want.VI = x.VI
		want.EN = x.EN
	case "release.set":
		want.Latest = x.Latest
		want.Minimum = x.Minimum
		want.URL = x.URL
		want.VI = x.VI
		want.EN = x.EN
	case "notice.one", "notice.all":
		want.VI = x.VI
		want.EN = x.EN
		want.Mode = x.Mode
	case "quota.default", "quota.override", "ttl.set", "backup.schedule":
		if x.Value == nil || *x.Value < 0 || *x.Value > maxSafe {
			return false
		}
		want.Value = x.Value
		if x.Action == "ttl.set" {
			want.Mode = x.Mode
		}
		if x.Action == "backup.schedule" {
			want.Days = x.Days
		}
	}
	return reflect.DeepEqual(x, want)
}
func audience(ctx context.Context, tx *sql.Tx) (int64, string, error) {
	rows, e := tx.QueryContext(ctx, `SELECT id,generation,version FROM d1.accounts WHERE status='active' ORDER BY id`)
	if e != nil {
		return 0, "", missing
	}
	defer rows.Close()
	var count int64
	h := sha256.New()
	for rows.Next() {
		var id string
		var gen, ver uint64
		if rows.Scan(&id, &gen, &ver) != nil || !token.MatchString(id) || gen == 0 || ver == 0 {
			return 0, "", missing
		}
		fmt.Fprintf(h, "%s:%d:%d\n", id, gen, ver)
		count++
	}
	if rows.Err() != nil || count == 0 || count > maxSafe {
		return 0, "", conflict
	}
	return count, hex.EncodeToString(h.Sum(nil)), nil
}
func planQuota(ctx context.Context, tx *sql.Tx, p *effect, at time.Time) error {
	x := p.Command
	v := p.Next
	old := quota.Policy{Revision: uint64(v.Revision), Default: *v.Quota, TTL: v.TTL, Override: map[c.Key]int64{}}
	rows, e := tx.QueryContext(ctx, `SELECT id,generation,quota_bytes FROM d1.accounts WHERE quota_bytes IS NOT NULL AND status<>'terminated'`)
	if e != nil {
		return missing
	}
	defer rows.Close()
	for rows.Next() {
		var k c.Key
		var n int64
		if rows.Scan(&k.ID, &k.Generation, &n) != nil {
			return missing
		}
		old.Override[k] = n
	}
	if rows.Err() != nil {
		return missing
	}
	next := old
	next.TTL = make(map[string]retention.Period)
	for k, t := range old.TTL {
		next.TTL[k] = t
	}
	next.Override = make(map[c.Key]int64)
	for k, n := range old.Override {
		next.Override[k] = n
	}
	key := c.Key{ID: x.Target, Generation: p.Generation}
	switch x.Action {
	case "quota.default":
		next.Default = *x.Value
		p.Before = fmt.Sprint(old.Default)
		p.After = fmt.Sprint(next.Default)
	case "quota.clear", "quota.override":
		n, ok := old.Override[key]
		p.Before = "inherit"
		if ok {
			p.Before = fmt.Sprint(n)
		}
		p.After = "inherit"
		delete(next.Override, key)
		if x.Value != nil {
			next.Override[key] = *x.Value
			p.After = fmt.Sprint(*x.Value)
		}
	case "ttl.set":
		t, ok := old.TTL[x.Target]
		if !ok || !one(x.Mode, "off", "day", "month", "year") {
			return invalid
		}
		next.TTL[x.Target] = retention.Period{Unit: x.Mode, Amount: int(*x.Value)}
		p.Before = fmt.Sprintf("%d %s", t.Amount, t.Unit)
		p.After = fmt.Sprintf("%d %s", *x.Value, x.Mode)
	}
	applied, e := quota.Replace(old, old.Revision, next, at, true)
	if e != nil || p.Before == p.After {
		return invalid
	}
	p.Next.Quota = &applied.Default
	p.Next.TTL = applied.TTL
	return nil
}
func (s Service) plan(ctx context.Context, tx *sql.Tx, v config, id string, x Command, at time.Time) (effect, error) {
	p := effect{Preview: Preview{ID: id, Command: x}, Next: v}
	if v.Revision != x.Expected {
		return p, conflict
	}
	if x.Version > 0 {
		p.Count = 1
		var e error
		switch x.Action {
		case "group.lock", "group.unlock":
			p.Kind = "group"
			e = tx.QueryRowContext(ctx, `SELECT status,members FROM d1.groups WHERE id=$1 AND version=$2 FOR UPDATE`, x.Target, x.Version).Scan(&p.Before, &p.Count)
		case "registration.approve", "registration.reject":
			p.Kind = "application"
			e = tx.QueryRowContext(ctx, `SELECT status FROM d1.applications WHERE id=$1 AND version=$2 FOR UPDATE`, x.Target, x.Version).Scan(&p.Before)
		default:
			p.Kind = "account"
			var devices int64
			e = tx.QueryRowContext(ctx, `SELECT status,generation,epoch,devices FROM d1.accounts WHERE id=$1 AND version=$2 AND status<>'terminated' FOR UPDATE`, x.Target, x.Version).Scan(&p.Before, &p.Generation, &p.Epoch, &devices)
			if one(x.Action, "account.lock", "account.revoke", "account.terminate") {
				p.Count = devices
			}
		}
		if e != nil || p.Count < 0 || p.Count > maxSafe {
			return p, conflict
		}
	}
	pair := Pair{x.VI, x.EN}
	switch x.Action {
	case "group.lock", "account.lock":
		if p.Before != "active" {
			return p, conflict
		}
		p.After = "locked"
	case "group.unlock", "account.unlock":
		if p.Before != "locked" {
			return p, conflict
		}
		p.After = "active"
	case "account.revoke":
		p.After = p.Before
	case "account.terminate":
		p.After = "terminated"
	case "registration.approve", "registration.reject":
		if p.Before != "pending" || v.Registration != "approval" {
			return p, conflict
		}
		p.After = "rejected"
		if x.Action == "registration.approve" {
			p.After = "approved"
		}
	case "registration.set":
		p.Before = v.Registration
		p.After = x.Mode
		p.Next.Registration = x.Mode
	case "maintenance.set":
		p.Before = v.Maintenance
		p.After = x.Mode
		p.Next.Maintenance = x.Mode
		p.Next.Message = pair
		p.Next.Until = x.Until
		if x.Mode != "none" {
			end, e := time.Parse(time.RFC3339, x.Until)
			if e != nil || !end.After(at) {
				return p, invalid
			}
			if e = s.text(ctx, "maintenance", pair); e != nil {
				return p, e
			}
		}
	case "release.set":
		r := Release{x.Latest, x.Minimum, x.URL, pair}
		if e := s.release(ctx, x.Target, r); e != nil {
			return p, e
		}
		prev := v.Releases[x.Target]
		p.Before = prev.Minimum + " / " + prev.Latest
		p.After = x.Minimum + " / " + x.Latest
		if prev == r {
			return p, conflict
		}
		p.Next.Releases = maps.Clone(v.Releases)
		p.Next.Releases[x.Target] = r
	case "notice.one", "notice.all":
		if !one(x.Mode, "update", "maintenance", "incident", "notice") {
			return p, invalid
		}
		if e := s.text(ctx, "notice", pair); e != nil {
			return p, e
		}
		if x.Action == "notice.all" {
			var e error
			p.Count, p.Members, e = audience(ctx, tx)
			if e != nil {
				return p, e
			}
		} else if p.Before != "active" {
			return p, conflict
		}
		p.After = "queued"
	case "quota.default", "quota.override", "quota.clear", "ttl.set":
		if e := planQuota(ctx, tx, &p, at); e != nil {
			return p, e
		}
	case "backup.schedule":
		if *x.Value < 1 || *x.Value > 8760 || x.Days < 1 || x.Days > 36500 {
			return p, invalid
		}
		p.Before = fmt.Sprintf("%dh / %dd", v.EveryHours, v.KeepDays)
		p.Next.EveryHours = int(*x.Value)
		p.Next.KeepDays = x.Days
		p.After = fmt.Sprintf("%dh / %dd", *x.Value, x.Days)
	case "backup.run":
		var busy bool
		if tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM d1.outbox WHERE topic='backup.run' AND status='queued')`).Scan(&busy) != nil || busy {
			return p, conflict
		}
		p.After = "queued"
	default:
		return p, invalid
	}
	if !validModes(p.Next.Modes) {
		return p, invalid
	}
	if one(x.Action, "registration.set", "maintenance.set", "backup.schedule") && reflect.DeepEqual(v, p.Next) {
		return p, conflict
	}
	if one(x.Action, "account.lock", "account.terminate", "account.revoke") {
		p.Epoch++
		if p.Epoch <= 0 {
			return p, conflict
		}
	}
	p.Next.Revision++
	if err := s.checkProjection(ctx, p.Next, x); err != nil {
		return p, err
	}
	return p, nil
}
func (s Service) mutate(ctx context.Context, tx *sql.Tx, p effect) error {
	x := p.Command
	var e error
	switch x.Action {
	case "account.lock", "account.unlock", "account.revoke", "account.terminate":
		e = changed(tx.ExecContext(ctx, `UPDATE d1.accounts SET version=version+1,status=$3,epoch=$4,devices=0,
 label=CASE WHEN $3='terminated' THEN '' ELSE label END, username=CASE WHEN $3='terminated' THEN '' ELSE username END,
 phone_index=CASE WHEN $3='terminated' THEN '' ELSE phone_index END, quota_bytes=CASE WHEN $3='terminated' THEN NULL ELSE quota_bytes END WHERE id=$1 AND version=$2 AND generation=$5`, x.Target, x.Version, p.After, p.Epoch, p.Generation))
	case "group.lock", "group.unlock":
		e = changed(tx.ExecContext(ctx, `UPDATE d1.groups SET version=version+1,status=$3 WHERE id=$1 AND version=$2`, x.Target, x.Version, p.After))
	case "registration.approve", "registration.reject":
		e = changed(tx.ExecContext(ctx, `UPDATE d1.applications SET version=version+1,status=$3 WHERE id=$1 AND version=$2`, x.Target, x.Version, p.After))
	case "quota.override", "quota.clear":
		e = changed(tx.ExecContext(ctx, `UPDATE d1.accounts SET version=version+1,quota_bytes=$3 WHERE id=$1 AND version=$2 AND generation=$4`, x.Target, x.Version, x.Value, p.Generation))
	}
	if e != nil {
		return e
	}
	if one(x.Action, "account.lock", "account.unlock", "account.revoke", "account.terminate", "group.lock", "group.unlock") {
		if s.Fences == nil || s.Fences.Restrict(ctx, tx, x.Action, x.Target, p.Generation, p.Epoch) != nil {
			return missing
		}
	}
	raw, e := json.Marshal(p.Next.Settings)
	if e != nil {
		return missing
	}
	if e = changed(tx.ExecContext(ctx, `UPDATE d1.control SET revision=revision+1,settings=$1::jsonb WHERE singleton AND revision=$2`, string(raw), x.Expected)); e != nil {
		return e
	}
	return enqueue(ctx, tx, p)
}
func (s Service) readback(ctx context.Context, tx *sql.Tx, p effect) error {
	current, e := s.load(ctx, tx, false)
	if e != nil || !reflect.DeepEqual(current, p.Next) {
		return conflict
	}
	x := p.Command
	var ok bool
	switch p.Kind {
	case "account":
		if one(x.Action, "quota.clear", "quota.override") {
			e = tx.QueryRowContext(ctx, `SELECT version=$2 AND quota_bytes IS NOT DISTINCT FROM $3::bigint AND generation=$4 FROM d1.accounts WHERE id=$1`, x.Target, x.Version+1, x.Value, p.Generation).Scan(&ok)
		} else if x.Action == "notice.one" {
			e = tx.QueryRowContext(ctx, `SELECT generation=$2 AND version=$3 AND status='active' FROM d1.accounts WHERE id=$1`, x.Target, p.Generation, x.Version).Scan(&ok)
		} else {
			e = tx.QueryRowContext(ctx, `SELECT version=$2 AND status=$3 AND epoch=$4 AND devices=0 AND generation=$5 FROM d1.accounts WHERE id=$1`, x.Target, x.Version+1, p.After, p.Epoch, p.Generation).Scan(&ok)
		}
	case "group":
		e = tx.QueryRowContext(ctx, `SELECT version=$2 AND status=$3 AND members=$4 FROM d1.groups WHERE id=$1`, x.Target, x.Version+1, p.After, p.Count).Scan(&ok)
	case "application":
		e = tx.QueryRowContext(ctx, `SELECT version=$2 AND status=$3 FROM d1.applications WHERE id=$1`, x.Target, x.Version+1, p.After).Scan(&ok)
	default:
		ok = true
	}
	if e != nil || !ok {
		return conflict
	}
	if one(x.Action, "account.lock", "account.unlock", "account.revoke", "account.terminate", "group.lock", "group.unlock") && (s.Fences == nil || s.Fences.Verify(ctx, tx, x.Action, x.Target, p.Generation, p.Epoch) != nil) {
		return missing
	}
	n := int64(1)
	if x.Action == "notice.all" {
		n = p.Count
	}
	if tx.QueryRowContext(ctx, `SELECT count(*)=$2 FROM d1.outbox WHERE id=$1 AND topic=$3 AND revision=$4 AND target=$5`, p.ID, n, x.Action, p.Next.Revision, x.Target).Scan(&ok) != nil || !ok {
		return missing
	}
	return nil
}
func audit(ctx context.Context, db interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}, id, owner string, x Command, rev int64, result, bind, change string) error {
	return changed(db.ExecContext(ctx, `INSERT INTO d1.audit(id,actor,action,target,reason,before_revision,after_revision,outcome,binding,change) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`, id, owner, x.Action, x.Target, x.Reason, x.Expected, rev, result, bind, change))
}
func receipt(ctx context.Context, db reader, id, bind string) (Receipt, error) {
	var r Receipt
	var old string
	e := db.QueryRowContext(ctx, `SELECT id,action,target,after_revision,outcome,at_time,change,binding FROM d1.audit WHERE id=$1 AND outcome IN ('committed','queued')`, id).Scan(&r.ID, &r.Action, &r.Target, &r.Revision, &r.Outcome, &r.At, &r.Change, &old)
	if e != nil {
		return Receipt{}, e
	}
	if old != bind {
		return Receipt{}, conflict
	}
	return r, nil
}
func (s Service) execute(ctx context.Context, a Session, id string, x Command, commit bool) (result any, err error) {
	proof := x.Confirmation
	x.Confirmation = ""
	if !x.valid() || commit != (proof != "") {
		return nil, invalid
	}
	attempted := false
	if commit {
		defer func() {
			if err != nil && !attempted {
				logCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
				defer cancel()
				if audit(logCtx, s.DB, id, s.Owner, x, x.Expected, "rejected", "", "unconfirmed") != nil {
					err = missing
				}
			}
		}()
	}
	request, e := binding([]any{s.Owner, s.Environment, s.MacSHA256, id, x, proof})
	if e != nil {
		return nil, e
	}
	var approvedAt time.Time
	if commit {
		if r, e := receipt(ctx, s.DB, id, request); e == nil {
			return r, nil
		} else if e != sql.ErrNoRows {
			return nil, e
		}
		var ok bool
		if s.DB.QueryRowContext(ctx, `SELECT binding=$2 AND deadline>clock_timestamp() FROM d1.previews WHERE id=$1`, id, proof).Scan(&ok) != nil || !ok {
			return nil, conflict
		}
		approval, e := s.Auth.StepUp(ctx, a.Handle, a.Mac, request)
		now := time.Now()
		if e != nil || approval.Session != a || approval.Binding != request || approval.At.After(now) || approval.At.Before(now.Add(-time.Minute)) || approval.At.Before(a.Issued) || !s.valid(a, now) {
			return nil, denied
		}
		approvedAt = approval.At
	}
	tx, e := s.DB.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if e != nil {
		return nil, missing
	}
	defer tx.Rollback()
	v, e := s.load(ctx, tx, true)
	if e != nil {
		return nil, e
	}
	if v.Revision != x.Expected {
		return nil, conflict
	}
	if _, e = receipt(ctx, tx, id, request); e != sql.ErrNoRows {
		return nil, conflict
	}
	now := time.Now().UTC()
	p, e := s.plan(ctx, tx, v, id, x, now)
	if e != nil {
		return nil, e
	}
	seal, e := binding([]any{s.Environment, s.Owner, a.Handle, p})
	if e != nil {
		return nil, e
	}
	fresh, e := s.Auth.Recheck(ctx, a.Mac, a.Handle)
	if e != nil || fresh != a || !s.valid(a, time.Now()) {
		return nil, denied
	}
	if !commit {
		p.Confirmation = seal
		p.Deadline = now.Add(2 * time.Minute)
		if p.Deadline.After(a.Expires) {
			p.Deadline = a.Expires
		}
		if changed(tx.ExecContext(ctx, `INSERT INTO d1.previews(id,binding,deadline) VALUES($1,$2,$3) ON CONFLICT DO NOTHING`, id, seal, p.Deadline)) != nil {
			return nil, conflict
		}
		if tx.Commit() != nil {
			return nil, missing
		}
		return p.Preview, nil
	}
	var deadline time.Time
	if seal != proof || tx.QueryRowContext(ctx, `DELETE FROM d1.previews WHERE id=$1 AND binding=$2 AND deadline>clock_timestamp() RETURNING deadline`, id, seal).Scan(&deadline) != nil {
		return nil, conflict
	}
	recheck := func() error {
		fresh, err := s.Auth.Recheck(ctx, a.Mac, a.Handle)
		now := time.Now()
		if !now.Before(deadline) {
			return conflict
		}
		if ctx.Err() != nil || err != nil || fresh != a || !s.valid(a, now) || approvedAt.After(now) || approvedAt.Before(now.Add(-time.Minute)) {
			return denied
		}
		return nil
	}
	if e = recheck(); e != nil {
		return nil, e
	}
	if e = s.mutate(ctx, tx, p); e != nil {
		return nil, e
	}
	outcome := "committed"
	if p.After == "queued" {
		outcome = "queued"
	}
	if e = audit(ctx, tx, id, s.Owner, x, p.Next.Revision, outcome, request, p.Before+" → "+p.After); e != nil {
		return nil, e
	}
	if e = s.readback(ctx, tx, p); e != nil {
		return nil, e
	}
	if e = recheck(); e != nil {
		return nil, e
	}
	attempted = true
	if tx.Commit() != nil {
		return nil, missing
	}
	check, e := s.DB.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if e != nil {
		return nil, missing
	}
	defer check.Rollback()
	if s.readback(ctx, check, p) != nil {
		return nil, missing
	}
	r, e := receipt(ctx, check, id, request)
	if e != nil || r.Action != x.Action || r.Target != x.Target || r.Revision != p.Next.Revision || r.Outcome != outcome {
		return nil, missing
	}
	return r, nil
}
