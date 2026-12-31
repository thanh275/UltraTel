package admin

import (
	"context"
	"database/sql"
	"regexp"
	"strings"
	"time"
)

type Query struct {
	View   string `json:"view"`
	Search string `json:"search"`
	Status string `json:"status"`
	Offset int    `json:"offset"`
	Hours  int    `json:"hours"`
}
type Row struct {
	ID             string     `json:"id"`
	Label          string     `json:"label,omitempty"`
	Username       string     `json:"username,omitempty"`
	Owner          string     `json:"owner,omitempty"`
	Status         string     `json:"status"`
	Version        int64      `json:"version,omitempty"`
	At             time.Time  `json:"at"`
	Seen           *time.Time `json:"seen,omitempty"`
	Number         *int64     `json:"number,omitempty"`
	Limit          *int64     `json:"limit,omitempty"`
	UsedBytes      *int64     `json:"usedBytes,omitempty"`
	HeldBytes      *int64     `json:"heldBytes,omitempty"`
	EffectiveLimit *int64     `json:"effectiveLimit,omitempty"`
	Action         string     `json:"action,omitempty"`
	Target         string     `json:"target,omitempty"`
	Reason         string     `json:"reason,omitempty"`
	Change         string     `json:"change,omitempty"`
}
type Page struct {
	Environment string     `json:"environment"`
	At          time.Time  `json:"at"`
	Revision    int64      `json:"revision"`
	Settings    Settings   `json:"settings"`
	Rows        []Row      `json:"rows"`
	More        bool       `json:"more"`
	Last        *time.Time `json:"last,omitempty"`
	Late        bool       `json:"late"`
}

var phoneIndexPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
var phone = regexp.MustCompile(`^\+?[0-9]{6,15}$`)

// Only projections of metadata. No SELECT *, identity credential, mailbox, chat
// message, saved item, object key, session credential or call participant query.
func (s Service) rows(ctx context.Context, tx *sql.Tx, q Query) (*sql.Rows, error) {
	term := q.Search
	switch q.View {
	case "accounts", "storage":
		// Only constants are used to construct this query. A phone number goes
		// to the private directory, never to D1 or its free-text predicates.
		match := `($1='' OR id=$1 OR strpos(lower(label),lower($1))>0 OR strpos(lower(username),lower($1))>0)`
		if phone.MatchString(term) {
			if s.Trust == nil {
				return nil, missing
			}
			index, err := s.Trust.PhoneIndex(ctx, term)
			if err != nil || !phoneIndexPattern.MatchString(index) || ctx.Err() != nil {
				return nil, missing
			}
			term = index
			match = `phone_index=$1`
		}
		const fields = `id,label,username,status,version,registered,last_seen,devices,quota_bytes`
		filter := ` FROM d1.accounts WHERE ` + match + ` AND ($2='' OR status=$2) ORDER BY id LIMIT 26 OFFSET $3`
		if q.View == "accounts" {
			return tx.QueryContext(ctx, `SELECT `+fields+filter, term, q.Status, q.Offset)
		}
		const projection = ` SELECT p.id,p.label,p.username,p.status,p.version,p.registered,p.last_seen,p.devices,p.quota_bytes,
 u.used_bytes,u.held_bytes FROM page p LEFT JOIN d1.storage_usage u
 ON u.environment=$4 AND u.owner_id=p.id AND u.generation=p.generation ORDER BY p.id`
		return tx.QueryContext(ctx, `WITH page AS MATERIALIZED (SELECT generation,`+fields+filter+`)`+projection, term, q.Status, q.Offset, s.Environment)
	case "groups":
		return tx.QueryContext(ctx, `SELECT id,label,owner_id,status,version,created,members FROM d1.groups WHERE ($1='' OR id=$1 OR strpos(lower(label),lower($1))>0) AND ($2='' OR status=$2) ORDER BY id LIMIT 26 OFFSET $3`, term, q.Status, q.Offset)
	case "registration":
		return tx.QueryContext(ctx, `SELECT id,label,status,version,created FROM d1.applications WHERE ($1='' OR id=$1 OR strpos(lower(label),lower($1))>0) AND ($2='' OR status=$2) ORDER BY created DESC,id LIMIT 26 OFFSET $3`, term, q.Status, q.Offset)
	case "audit":
		return tx.QueryContext(ctx, `SELECT id,actor,action,target,reason,change,after_revision,outcome,at_time FROM d1.audit WHERE ($1='' OR id=$1 OR target=$1) AND ($2='' OR outcome=$2) ORDER BY seq DESC LIMIT 26 OFFSET $3`, term, q.Status, q.Offset)
	case "notices", "backup":
		return tx.QueryContext(ctx, `SELECT id,topic,target,revision,status,max(updated) AS stamp,count(*) FROM d1.outbox WHERE (($1='notices' AND topic IN ('notice.one','notice.all')) OR ($1='backup' AND topic='backup.run')) AND ($2='' OR id=$2 OR target=$2) AND ($3='' OR status=$3) GROUP BY id,topic,target,revision,status ORDER BY stamp DESC,id,status LIMIT 26 OFFSET $4`, q.View, term, q.Status, q.Offset)
	case "overview":
		return tx.QueryContext(ctx, `WITH recent AS (SELECT DISTINCT ON(name) name,measured,valid_until,value,coalesce(status,'') AS state FROM d1.metrics WHERE measured<=transaction_timestamp() AND measured>=transaction_timestamp()-$1::int * interval '1 hour' AND name IN ('accounts','online','newToday','messagesToday','activeCalls','groups','chat','calls','database','r2','sms','email','backup','cpu','ram','disk','bandwidth','storage','connections','alerts') ORDER BY name,measured DESC) SELECT name,measured,value,state FROM recent WHERE
 ((name IN ('accounts','groups','newToday') AND valid_until IS NULL) OR
  (name NOT IN ('accounts','groups','newToday') AND isfinite(valid_until) AND valid_until>measured AND valid_until>transaction_timestamp()))
 AND ($2='' OR name=$2) AND ($3='' OR state=$3) ORDER BY name LIMIT 26 OFFSET $4`, q.Hours, term, q.Status, q.Offset)
	case "versions", "maintenance":
		return nil, nil
	default:
		return nil, invalid
	}
}
func healthMetric(name string) bool {
	return one(name, "chat", "calls", "database", "r2", "sms", "email", "backup")
}

func numericMetric(name string) bool {
	return one(name, "accounts", "online", "newToday", "messagesToday", "activeCalls", "groups", "cpu", "ram", "disk", "bandwidth", "storage", "connections", "alerts")
}

func validMetric(name string, n *int64, state string) bool {
	if healthMetric(name) {
		return n == nil && one(state, "ok", "warning", "down", "unknown")
	}
	return numericMetric(name) && n != nil && *n >= 0 && *n <= maxSafe && state == "" && (name != "cpu" || *n <= 100)
}

func scanRow(view string, rows *sql.Rows) (Row, error) {
	var r Row
	var e error
	switch view {
	case "storage":
		e = rows.Scan(&r.ID, &r.Label, &r.Username, &r.Status, &r.Version, &r.At, &r.Seen, &r.Number, &r.Limit, &r.UsedBytes, &r.HeldBytes)
		if (r.UsedBytes == nil) != (r.HeldBytes == nil) || r.UsedBytes != nil && (*r.UsedBytes < 0 || *r.HeldBytes < 0 || *r.UsedBytes > maxSafe || *r.HeldBytes > maxSafe-*r.UsedBytes) {
			return Row{}, missing
		}
	case "accounts":
		e = rows.Scan(&r.ID, &r.Label, &r.Username, &r.Status, &r.Version, &r.At, &r.Seen, &r.Number, &r.Limit)
	case "groups":
		e = rows.Scan(&r.ID, &r.Label, &r.Owner, &r.Status, &r.Version, &r.At, &r.Number)
	case "registration":
		e = rows.Scan(&r.ID, &r.Label, &r.Status, &r.Version, &r.At)
	case "audit":
		e = rows.Scan(&r.ID, &r.Owner, &r.Action, &r.Target, &r.Reason, &r.Change, &r.Version, &r.Status, &r.At)
	case "notices", "backup":
		e = rows.Scan(&r.ID, &r.Action, &r.Target, &r.Version, &r.Status, &r.At, &r.Number)
	case "overview":
		e = rows.Scan(&r.ID, &r.At, &r.Number, &r.Status)
	default:
		return Row{}, invalid
	}
	if e != nil || r.At.IsZero() || !token.MatchString(r.ID) || r.Limit != nil && (*r.Limit < 0 || *r.Limit > maxSafe) || r.Seen != nil && (r.Seen.IsZero() || r.Seen.Before(r.At)) {
		return Row{}, missing
	}
	if view == "overview" {
		if r.At.Nanosecond()%1000 != 0 || !validMetric(r.ID, r.Number, r.Status) {
			return Row{}, missing
		}
	} else if r.Version <= 0 || r.Version > maxSafe || r.Number != nil && (*r.Number < 0 || *r.Number > maxSafe) {
		return Row{}, missing
	}
	return r, nil
}
func (s Service) query(ctx context.Context, q Query) (Page, error) {
	p := Page{Rows: []Row{}, Environment: s.Environment}
	if len(q.Search) > 256 || strings.TrimSpace(q.Search) != q.Search || q.Status != "" && !token.MatchString(q.Status) || q.Offset < 0 || q.Offset > 1000000 || q.Hours < 1 || q.Hours > 8760 {
		return p, invalid
	}
	tx, e := s.DB.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if e != nil {
		return p, missing
	}
	defer tx.Rollback()
	v, e := s.load(ctx, tx, false)
	if e != nil {
		return p, e
	}
	p.Revision = v.Revision
	p.Settings = v.Settings
	if tx.QueryRowContext(ctx, `SELECT transaction_timestamp()`).Scan(&p.At) != nil || p.At.IsZero() {
		return p, missing
	}
	b, e := schedule(ctx, tx, v)
	if e != nil {
		return p, e
	}
	if !b.Previous.IsZero() {
		p.Last = &b.Previous
	}
	p.Late = b.Previous.IsZero() || !p.At.Before(b.Previous.Add(time.Duration(b.EveryHours)*time.Hour))
	rows, e := s.rows(ctx, tx, q)
	if e != nil {
		return p, e
	}
	if rows == nil {
		return p, nil
	}
	defer rows.Close()
	windowStart := p.At.Add(-time.Duration(q.Hours) * time.Hour)
	metrics := make(map[string]bool)
	for rows.Next() {
		r, e := scanRow(q.View, rows)
		if e != nil {
			return p, e
		}
		if r.At.After(p.At) || r.Seen != nil && r.Seen.After(p.At) {
			return p, missing
		}
		if q.View == "storage" {
			limit := r.Limit
			if limit == nil {
				limit = v.Settings.Quota
			}
			if limit == nil || *limit < 0 || *limit > maxSafe {
				return p, missing
			}
			effective := *limit
			r.EffectiveLimit = &effective
		}
		if q.View == "overview" {
			if r.At.Before(windowStart) || metrics[r.ID] {
				return p, missing
			}
			metrics[r.ID] = true
		}
		if len(p.Rows) == 25 {
			p.More = true
			break
		}
		p.Rows = append(p.Rows, r)
	}
	if rows.Err() != nil {
		return p, missing
	}
	return p, nil
}

// Measurements is a trusted server collector, not an HTTP method. Missing fields
// are not synthesized; append only measured data with the source's timestamp.
type Measurements interface {
	Read(context.Context, string, string) (time.Time, *int64, string, error)
}

type currentSampleSource interface {
	ValidUntil() time.Time
	CurrentSample(env, name string, at time.Time) bool
}

func (s Service) Measure(ctx context.Context, source Measurements, name string) error {
	if ctx == nil || ctx.Err() != nil || s.DB == nil || source == nil || !token.MatchString(s.Environment) {
		return missing
	}
	if !healthMetric(name) && !numericMetric(name) {
		return invalid
	}
	external := !one(name, "accounts", "groups", "newToday")
	checker, ok := source.(currentSampleSource)
	if external && !ok {
		return missing
	}
	at, n, state, e := source.Read(ctx, s.Environment, name)
	if e != nil {
		return missing
	}
	if n != nil {
		value := *n
		n = &value
	}
	var until *time.Time
	if external {
		expire := checker.ValidUntil().UTC().Truncate(time.Microsecond)
		if !expire.After(at) || expire.Year() > 9999 || at.Location() != time.UTC {
			return missing
		}
		until = &expire
	}
	current := func() bool {
		return ctx.Err() == nil && (!external || checker.CurrentSample(s.Environment, name, at) &&
			checker.ValidUntil().UTC().Truncate(time.Microsecond).Equal(*until) && time.Now().Before(*until))
	}
	if at.IsZero() || at.Nanosecond()%1000 != 0 || at.After(time.Now()) || !validMetric(name, n, state) || !current() {
		return missing
	}
	tx, e := s.DB.BeginTx(ctx, nil)
	if e != nil {
		return missing
	}
	defer tx.Rollback()
	if _, e = s.load(ctx, tx, false); e != nil {
		return e
	}
	if !current() {
		return missing
	}
	// A source may repeat its last signed sample until it expires. Never update
	// the observation or claim a fresher time. An existing key succeeds only
	// after reading back the exact value and state in this transaction.
	res, err := tx.ExecContext(ctx, `INSERT INTO d1.metrics(name,measured,value,status,valid_until) VALUES($1,$2,$3,nullif($4::text,''),$5) ON CONFLICT (name,measured) DO NOTHING`, name, at, n, state, until)
	if err != nil {
		return missing
	}
	inserted, err := res.RowsAffected()
	if err != nil || (inserted != 0 && inserted != 1) {
		return missing
	}
	var exact bool
	if tx.QueryRowContext(ctx, `SELECT value IS NOT DISTINCT FROM $3::bigint AND status IS NOT DISTINCT FROM nullif($4::text,'') AND valid_until IS NOT DISTINCT FROM $5::timestamptz FROM d1.metrics WHERE name=$1 AND measured=$2`, name, at, n, state, until).Scan(&exact) != nil || !exact {
		return missing
	}
	if !current() {
		return missing
	}
	return tx.Commit()
}
