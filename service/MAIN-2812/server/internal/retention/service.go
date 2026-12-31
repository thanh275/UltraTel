package retention

import (
	"errors"
	"maps"
	"time"
	c "ultratel.local/chat/internal/chatcore"
	m "ultratel.local/chat/internal/messages"
)

var OverLimit = errors.New("MAX_DURATION")

type Period struct {
	Unit   string
	Amount int
}
type Policy struct {
	Room           string
	Version        uint64
	Value          Period
	EffectiveAfter uint64
}

// UTC calendar months clamp to the last existing day. Zero time = no limit.
func (p Period) End(sent time.Time) (time.Time, error) {
	t := sent.UTC()
	if sent.IsZero() {
		return time.Time{}, c.Invalid
	}
	if p.Unit == "off" && p.Amount == 0 {
		return time.Time{}, nil
	}
	if p.Amount < 1 {
		return time.Time{}, c.Invalid
	}
	n := p.Amount
	var u time.Duration
	switch p.Unit {
	case "minute":
		u = time.Minute
	case "hour":
		u = time.Hour
	case "day":
		u = 24 * time.Hour
	case "month", "year":
		if n > 12*9999 {
			return time.Time{}, c.Invalid
		}
		if p.Unit == "year" {
			n *= 12
		}
		first := time.Date(t.Year(), t.Month(), 1, t.Hour(), t.Minute(), t.Second(), t.Nanosecond(), time.UTC).AddDate(0, n, 0)
		if first.Year() > 9999 {
			return time.Time{}, c.Invalid
		}
		days := first.AddDate(0, 1, -1).Day()
		return first.AddDate(0, 0, min(t.Day(), days)-1), nil
	default:
		return time.Time{}, c.Invalid
	}
	if uint64(n) > uint64((1<<63-1)/u) {
		return time.Time{}, c.Invalid
	}
	return t.Add(time.Duration(n) * u), nil
}
func (p Policy) Expiry(room string, seq uint64, at time.Time, admin Period) (time.Time, error) {
	if room == "" || room != p.Room || seq <= p.EffectiveAfter {
		return time.Time{}, c.Stale
	}
	user, e := p.Value.End(at)
	if e != nil {
		return time.Time{}, e
	}
	bound, e := admin.End(at)
	if e != nil {
		return time.Time{}, e
	}
	if user.IsZero() || !bound.IsZero() && bound.Before(user) {
		return bound, nil
	}
	return user, nil
}
func SetPolicy(a c.Actor, r c.Room, prev Policy, version, lastSeq uint64, value, cap Period) (Policy, error) {
	if r.Check(a) != nil || r.Kind == c.Official {
		return prev, c.Denied
	}
	if r.Kind == c.Group && r.Members[a.Key()].Role != c.Owner && r.Members[a.Key()].Role != c.Deputy {
		return prev, c.Denied
	}
	if prev.Room != r.ID || prev.Version != version || lastSeq < prev.EffectiveAfter {
		return prev, c.Stale
	}
	want, e := value.End(a.At)
	if e != nil {
		return prev, e
	}
	limit, e := cap.End(a.At)
	if e != nil {
		return prev, e
	}
	if !want.IsZero() && !limit.IsZero() && want.After(limit) {
		return prev, OverLimit
	}
	next, e := c.Next(version)
	if e != nil {
		return prev, e
	}
	return Policy{r.ID, next, value, lastSeq}, nil
}

// A deletion record contains no text, attachment URL or quote body. Only the
// affected grant is invalidated. Independent forwards retain their own grants.
type Tombstone struct {
	Room, ID, Reason, Scope string
	Viewer                  c.Key
	Through, Revision       uint64
	DropRow                 bool
}
type Clean struct {
	Marker     Tombstone
	Reference  string
	Invalidate []string
}

func plan(t Tombstone, grant string) Clean {
	return Clean{t, grant, []string{"receipt", "pin", "quote", "preview", "draft_link", "index", "object_grant", "backup_journal", "unread", "other_devices"}}
}
func ExpireContent(a c.Actor, r c.Room, x m.Message, version uint64, scope string) (m.Message, Clean, error) {
	if scope != "self" && scope != "all" {
		return x, Clean{}, c.Invalid
	}
	if !x.Access(a, r) || r.Kind == c.Official || x.Removed {
		return x, Clean{}, c.Denied
	}
	if x.Version != version || x.Hidden[a.Key()] {
		return x, Clean{}, c.Stale
	}
	next, e := c.Next(version)
	if e != nil {
		return x, Clean{}, e
	}
	who := a.Key()
	grant := x.Media.Grant
	t := Tombstone{Room: r.ID, ID: x.ID, Reason: "manual", Scope: scope, Revision: next, Through: x.Seq}
	switch scope {
	case "self":
		t.Viewer = who
		x.Hidden = maps.Clone(x.Hidden)
		if x.Hidden == nil {
			x.Hidden = map[c.Key]bool{}
		}
		x.Hidden[who] = true
		x.PersonalPins = maps.Clone(x.PersonalPins)
		delete(x.PersonalPins, who)
		x.Receipts = maps.Clone(x.Receipts)
		delete(x.Receipts, who)
		x.Reactions = maps.Clone(x.Reactions)
		delete(x.Reactions, who)
	case "all":
		if r.Kind == c.Group && !x.CanRemoveForAll(a, r) {
			return x, Clean{}, c.Denied
		}
		x = m.Message{ID: x.ID, Room: x.Room, Seq: x.Seq, Sent: x.Sent, Expires: x.Expires, Removed: true}
	default:
		return x, Clean{}, c.Invalid
	}
	x.Version = next
	return x, plan(t, grant), nil
}

// Restricted worker, not an API action. A read already excludes this item at expiry.
func Sweep(at time.Time, x m.Message, expected uint64) (m.Message, Clean, error) {
	if at.IsZero() || x.Expires.IsZero() || at.Before(x.Expires) || x.Expired || x.Version != expected {
		return x, Clean{}, c.Stale
	}
	n, e := c.Next(x.Version)
	if e != nil {
		return x, Clean{}, e
	}
	t := Tombstone{Room: x.Room, ID: x.ID, Reason: "expired", Scope: "all", Through: x.Seq, Revision: n}
	return m.Message{ID: x.ID, Room: x.Room, Seq: x.Seq, Version: n, Expired: true}, plan(t, x.Media.Grant), nil
}
func ClearHistory(a c.Actor, r c.Room, version, through uint64, scope string, drop bool) (c.Room, Clean, error) {
	if r.Check(a) != nil || r.Kind == c.Official {
		return r, Clean{}, c.Denied
	}
	if r.Version != version {
		return r, Clean{}, c.Stale
	}
	if scope != "self" && scope != "all" {
		return r, Clean{}, c.Invalid
	}
	if r.Kind == c.Group && scope == "all" && (r.Members[a.Key()].Role != c.Owner || drop) {
		return r, Clean{}, c.Denied
	}
	n, e := c.Next(version)
	if e != nil {
		return r, Clean{}, e
	}
	members := maps.Clone(r.Members)
	t := Tombstone{Room: r.ID, Reason: "clear", Scope: scope, Through: through, Revision: n, DropRow: drop}
	if scope == "self" {
		t.Viewer = a.Key()
	}
	for k, v := range members {
		if scope == "self" && k != a.Key() {
			continue
		}
		if v.ClearedThrough > through {
			return r, Clean{}, c.Stale
		}
		v.ClearedThrough = through
		members[k] = v
	}
	r.Members = members
	r.Version = n
	return r, plan(t, ""), nil
}
