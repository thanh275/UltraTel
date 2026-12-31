package contacts

import (
	"maps"
	"slices"
	"strings"
	"ultratel.local/chat/internal/alerts"
	c "ultratel.local/chat/internal/chatcore"
	p "ultratel.local/chat/internal/profile"
)

type JoinChange struct {
	Book      Book
	Directory p.Directory
	Joining   Joining
	Event     *alerts.Event
}

// PlanJoined accepts only trusted, normalized internal registration inputs.
// Under the pair lock, persist the edge, row, seen marker, directory and outbox
// atomically. Revalidate consent before delivering the event.
func PlanJoined(b Book, d p.Directory, sub Subscription, m Match, freshRow, eventID string) (JoinChange, error) {
	k := m.Pair
	v := b.Consent
	if !k.Owner.Valid() || !k.Target.Valid() || k.Owner == k.Target {
		return JoinChange{}, c.Invalid
	}
	if !v.Asked || !v.Enabled || v.AfterRestart || v.Owner != k.Owner || sub.Owner != k.Owner || m.ConsentVersion == 0 || v.Version != m.ConsentVersion || sub.Version != m.ConsentVersion {
		return JoinChange{}, c.Denied
	}
	if m.NormalizedNumber == "" || strings.TrimSpace(m.NormalizedNumber) != m.NormalizedNumber {
		return JoinChange{}, c.Invalid
	}
	if !slices.Contains(sub.Numbers, m.NormalizedNumber) {
		return JoinChange{}, c.Denied
	}
	if e, ok := b.Edges[k.Target]; ok && (e.Owner != k.Owner || e.Target != k.Target || e.Revision == 0) {
		return JoinChange{}, c.Stale
	}
	out := b
	out.Edges = maps.Clone(b.Edges)
	out.Rows = maps.Clone(b.Rows)
	out.Seen = maps.Clone(b.Seen)
	j, err := out.ApplyJoined(d, m, freshRow)
	if err != nil {
		return JoinChange{}, err
	}
	if !j.Notify {
		return JoinChange{Book: b, Directory: d, Joining: j}, nil
	}
	if j.Row == "" || strings.TrimSpace(j.Row) != j.Row || eventID == "" || strings.TrimSpace(eventID) != eventID {
		return JoinChange{}, c.Invalid
	}
	for pair, row := range out.Rows {
		if pair != k && row == j.Row {
			return JoinChange{}, c.Stale
		}
	}
	d, err = PublishEdges(d, out)
	if err != nil {
		return JoinChange{}, err
	}
	return JoinChange{
		Book:      out,
		Directory: d,
		Joining:   j,
		Event:     &alerts.Event{ID: eventID, Kind: "joined", To: k.Owner, From: k.Target},
	}, nil
}
