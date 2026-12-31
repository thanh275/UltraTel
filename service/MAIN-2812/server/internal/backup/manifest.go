package backup

import (
	"time"
	s "ultratel.local/chat/snapshot"
)

// @H3a
// The pin keeps the object set stable until snapshot transfer finishes.
type Pin struct {
	Manifest                          s.Manifest
	Environment                       string
	Database, Objects, Config, Ledger bool
	PinnedAt                          uint64
}

func Seal(p Pin) (s.Manifest, error) {
	m := p.Manifest
	if m.Validate(p.Environment) != nil || !p.Database || !p.Objects || !p.Config || !p.Ledger || p.PinnedAt != m.DBSeq {
		return s.Manifest{}, s.Err
	}
	m.Items = append([]s.Item(nil), m.Items...)
	return m, nil
}

// @H3b
type scope struct {
	id         string
	generation uint64
}
type edge struct {
	who  scope
	what string
}

func ReconcileRestore(m s.Manifest, zone string, at time.Time, actual []s.Item, l s.Ledger, rows []s.Row, expectedRows int) (s.Plan, error) {
	fail := s.Plan{}
	if at.IsZero() || at.Before(m.At) || m.Validate(zone) != nil || m.Match(actual) != nil || l.Environment != zone || l.Snapshot != m.ID || !l.Independent || !l.Verified || !l.AtHead || l.From != m.Ledger || l.Latest < l.From || l.Latest-l.From != uint64(len(l.Entries)) || expectedRows != len(rows) {
		return fail, s.Err
	}
	gone := map[scope]bool{}
	left := map[edge]bool{}
	hide := map[edge]bool{}
	removed := map[string]bool{}
	floor := map[edge]uint64{}
	objects := map[string]bool{}
	for _, v := range actual {
		if v.Kind == "object" {
			objects[v.ID] = true
		}
	}
	for i, t := range l.Entries {
		if t.Offset != l.From+uint64(i)+1 {
			return fail, s.Err
		}
		k := scope{t.Account, t.Generation}
		if t.Kind != "remove" && (k.id == "" || k.generation == 0) {
			return fail, s.Err
		}
		r := edge{k, t.Room}
		switch t.Kind {
		case "retire":
			gone[k] = true
		case "leave":
			if t.Room == "" {
				return fail, s.Err
			}
			left[r] = true
		case "clear":
			if t.Room == "" || t.Through == 0 {
				return fail, s.Err
			}
			floor[r] = max(floor[r], t.Through)
		case "hide":
			if t.Reference == "" {
				return fail, s.Err
			}
			hide[edge{k, t.Reference}] = true
		case "remove":
			if t.Reference == "" {
				return fail, s.Err
			}
			removed[t.Reference] = true
		default:
			return fail, s.Err
		}
	}
	plan := s.Plan{Snapshot: m.ID, Ledger: l.Latest, Quarantined: true}
	ids := map[string]bool{}
	for _, x := range rows {
		if x.ID == "" || ids[x.ID] || x.Account == "" || x.Generation == 0 || x.Seq == 0 || x.Seq > m.DBSeq || x.Object != "" && !objects[x.Object] {
			return fail, s.Err
		}
		ids[x.ID] = true
		k := scope{x.Account, x.Generation}
		r := edge{k, x.Room}
		drop := gone[k] || x.Revoked || !x.Expires.IsZero() && !at.Before(x.Expires) || left[r] || x.Seq <= floor[r] || hide[edge{k, x.Reference}] || removed[x.Reference]
		switch x.Kind {
		case "session", "grant", "token", "attempt", "pending", "device", "route":
			drop = true
		case "message", "saved", "attachment", "membership", "draft":
			if x.Room == "" || x.Reference == "" || x.Kind == "attachment" && x.Object == "" {
				return fail, s.Err
			}
		case "account", "profile", "contact", "call", "quota":
		default:
			return fail, s.Err
		}
		if drop {
			plan.Remove = append(plan.Remove, x.ID)
		} else {
			plan.Retain = append(plan.Retain, x.ID)
		}
	}
	plan.Order()
	return plan, nil
}
