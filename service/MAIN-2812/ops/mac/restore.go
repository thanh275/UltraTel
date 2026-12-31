package mac

import (
	"sort"
	"time"
	s "ultratel.local/chat/snapshot"
)

// @H3a
type Policy struct {
	Zone             string
	Every, Retention time.Duration
}
type Availability struct {
	Online, Encrypted, Power, Private, Manual bool
	Free                                      int64
	Now, Last                                 time.Time
}
type Status struct {
	Last             time.Time
	Late, Due, Ready bool
}

func Report(p Policy, a Availability) Status {
	late := a.Last.IsZero() || !a.Now.Before(a.Last.Add(p.Every))
	return Status{Last: a.Last, Late: late, Due: late || a.Manual, Ready: a.Online && a.Encrypted && a.Power && a.Private && a.Free > 0 && p.Zone != "" && p.Every > 0 && p.Retention > 0 && !a.Now.IsZero() && !a.Last.After(a.Now)}
}

// Reuse returns true only for a verified local encrypted block in this environment.
type Vault interface {
	Lock(string) (func(), error)
	Stage(s.Manifest) error
	Reuse(s.Item) (bool, error)
	Fetch(s.Item) error
	Measure() ([]s.Item, error)
	Commit(s.Manifest) (s.Receipt, error)
	Abort()
}

func Capture(p Policy, a Availability, m s.Manifest, v Vault) (s.Receipt, error) {
	none := s.Receipt{}
	state := Report(p, a)
	if !state.Ready || !state.Due || v == nil || m.Validate(p.Zone) != nil || m.At.After(a.Now) || !m.At.After(a.Last) {
		return none, s.Err
	}
	release, e := v.Lock(p.Zone)
	if e != nil || release == nil {
		return none, s.Err
	}
	defer release()
	if e = v.Stage(m); e != nil {
		return none, e
	}
	done := false
	defer func() {
		if !done {
			v.Abort()
		}
	}()
	available := a.Free
	for _, x := range m.Items {
		ok, e := v.Reuse(x)
		if e != nil {
			return none, e
		}
		if !ok {
			if available < x.Bytes {
				return none, s.Err
			}
			available -= x.Bytes
			if e = v.Fetch(x); e != nil {
				return none, e
			}
		}
	}
	measured, e := v.Measure()
	if e != nil || m.Match(measured) != nil {
		return none, s.Err
	}
	rc, e := v.Commit(m)
	if e != nil || rc.Snapshot != m.ID || rc.Environment != p.Zone || rc.At.Before(m.At) || rc.Watermark != m.Ledger || rc.Items != len(m.Items) || rc.Bytes != m.Bytes {
		return none, s.Err
	}
	done = true
	return rc, nil
}

// Report only: a human approves exact counts separately. Never remove the last good copy.
func Candidates(p Policy, now time.Time, last s.Receipt, older []s.Receipt) ([]string, error) {
	if p.Retention <= 0 || now.IsZero() || last.At.IsZero() || last.At.After(now) || last.Environment != p.Zone || last.Snapshot == "" {
		return nil, s.Err
	}
	var ids []string
	seen := map[string]bool{}
	for _, r := range older {
		if r.Environment != p.Zone || r.Snapshot == "" || seen[r.Snapshot] || r.At.IsZero() || r.At.After(last.At) {
			return nil, s.Err
		}
		seen[r.Snapshot] = true
		if r.Snapshot != last.Snapshot && r.At.Before(now.Add(-p.Retention)) {
			ids = append(ids, r.Snapshot)
		}
	}
	sort.Strings(ids)
	return ids, nil
}

// @H3b
// No production publish or promotion operation exists here.
type Sandbox interface {
	Isolated(string, string) bool
	Verify(s.Manifest) error
	Measure() ([]s.Item, error)
	Reconcile(s.Manifest, []s.Item) (s.Plan, error)
	ApplyAndAudit(s.Plan) error
	Head(string) (uint64, error)
}

func validRestorePlanIDs(plan s.Plan) bool {
	seen := map[string]bool{}
	for _, ids := range [][]string{plan.Remove, plan.Retain} {
		for _, id := range ids {
			if id == "" || seen[id] {
				return false
			}
			seen[id] = true
		}
	}
	return true
}

func Restore(p Policy, m s.Manifest, target string, v Sandbox) (s.Plan, error) {
	none := s.Plan{}
	if v == nil || target == "" || target == p.Zone || m.Validate(p.Zone) != nil || !v.Isolated(p.Zone, target) || v.Verify(m) != nil {
		return none, s.Err
	}
	actual, e := v.Measure()
	if e != nil || m.Match(actual) != nil {
		return none, s.Err
	}
	plan, e := v.Reconcile(m, actual)
	if e != nil || !plan.Quarantined || plan.Snapshot != m.ID || plan.Ledger < m.Ledger || !validRestorePlanIDs(plan) {
		return none, s.Err
	}
	head, e := v.Head(p.Zone)
	if e != nil || head != plan.Ledger || !v.Isolated(p.Zone, target) {
		return none, s.Err
	}
	if v.ApplyAndAudit(plan) != nil {
		return none, s.Err
	}
	head, e = v.Head(p.Zone)
	if e != nil || head != plan.Ledger || !v.Isolated(p.Zone, target) {
		return none, s.Err
	}
	return plan, nil
}
