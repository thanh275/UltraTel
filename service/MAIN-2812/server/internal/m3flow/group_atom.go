package m3flow

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"time"
	"unicode/utf8"

	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
	g "ultratel.local/chat/internal/groups"
	p "ultratel.local/chat/internal/profile"
)

type GroupPorts struct {
	// CreateID derives a stable opaque ID from owner and key without allocation or I/O.
	CreateID func(c.Key, string) (string, error)
	// Open binds the domain to the supplied transaction without writing.
	Open func(context.Context, *sql.Tx) (GroupDomain, error)
}

type GroupDomain interface {
	// Prepare locks the group, resolves the exact target from trusted directory or
	// invitation data, and supplies a fresh sequence, event ID and create/rotate link.
	Prepare(c.Actor, c.Command, GroupInput) (g.Group, p.Directory, c.Key, uint64, string, string, error)
	// Save CASes the group, rekeys, applies revocations, cleanup and effects,
	// and persists the exact join status in this transaction.
	Save(c.Command, g.Result) error
	PriorStatus(c.Receipt) (string, error)
}

type groupLease struct {
	c.Transaction
	domain GroupDomain
	ticket devices.Ticket
	cmd    c.Command
	in     GroupInput
	seq    uint64
	event  string
	status string
}

var _ g.Tx = (*groupLease)(nil)

func validGroupJoinStatus(status string) bool {
	return status == "joined" || status == "pending" || status == "rejected"
}

// Replays use the original ticket and the full canonical input. A reused
// operation ID cannot select a receipt for a different payload or session.
func (l *groupLease) bound() bool {
	cmd, err := bindGroupInput(l.ticket, l.cmd.ID, l.in)
	return err == nil && cmd == l.cmd
}

func (l *groupLease) complete(r c.Receipt) bool {
	return l.bound() && r.Command == l.cmd && r.Subject == l.cmd.Resource && r.Revision == l.in.Version+1 &&
		r.EventID != "" && r.Seq != 0 && !r.At.IsZero()
}

func (l *groupLease) Previous() (c.Receipt, bool, error) {
	r, found, err := l.Transaction.Previous()
	if err != nil || !found {
		return r, found, err
	}
	if !l.complete(r) {
		return c.Receipt{}, false, c.Stale
	}
	if l.cmd.Kind == "joinGroup" {
		status, err := l.domain.PriorStatus(r)
		if err != nil {
			return c.Receipt{}, false, err
		}
		if !validGroupJoinStatus(status) {
			return c.Receipt{}, false, c.Stale
		}
		l.status = status
	}
	l.seq, l.event = r.Seq, r.EventID
	return r, true, nil
}

func (l *groupLease) ResolveGroup(a c.Actor, cmd c.Command) (g.Group, p.Directory, g.Command, uint64, string, error) {
	fail := func(err error) (g.Group, p.Directory, g.Command, uint64, string, error) {
		return g.Group{}, p.Directory{}, g.Command{}, 0, "", err
	}
	in := l.in
	if cmd != l.cmd || !l.bound() || a.Ticket != l.ticket || a.Key() != cmd.Actor || a.Authorize() != nil ||
		cmd.Kind != in.Operation || cmd.Resource != in.Group || l.event != "" {
		return fail(c.Denied)
	}
	old, dir, target, seq, event, link, err := l.domain.Prepare(a, cmd, in)
	if err != nil {
		return fail(err)
	}
	if old.ID != cmd.Resource || old.Version != in.Version || seq <= old.Last || event == "" {
		return fail(c.Stale)
	}
	// A trusted resolver may return the implicit actor of an invitation.
	if in.Operation == "joinGroup" && in.Target == "" && target == a.Key() {
		switch in.Channel {
		case "link", "qr", "share":
			target = c.Key{}
		}
	}
	x, err := bindGroupCommand(in, old, target, link)
	if err != nil {
		return fail(err)
	}
	l.seq, l.event = seq, event
	return old, dir, x, seq, event, nil
}

func bindGroupCommand(in GroupInput, old g.Group, target c.Key, link string) (g.Command, error) {
	if err := validateGroupWrite(in); err != nil {
		return g.Command{}, err
	}
	if in.Group != old.ID || in.Version != old.Version {
		return g.Command{}, c.Stale
	}
	if in.Target == "" && target != (c.Key{}) {
		return g.Command{}, c.Denied
	}
	x := g.Command{
		Version: in.Version, Action: in.Action, Channel: in.Channel, Value: in.Value,
		On: in.Enabled, Confirmed: in.Confirmed, Duration: time.Duration(in.DurationSeconds) * time.Second,
	}
	if in.Target != "" {
		if !target.Valid() {
			return g.Command{}, c.Denied
		}
		x.Target = target
	}
	switch in.Channel {
	case "contact", "phone", "username":
		x.Resolved = x.Target.Valid()
	case "link", "qr", "share":
		x.Link = in.Invitation
	}
	switch {
	case in.Operation == "createGroup":
		if link == "" {
			return g.Command{}, c.Stale
		}
		x.Value, x.Link = in.Profile, link
	case in.Action == "rotate":
		if link == "" || link == old.Link {
			return g.Command{}, c.Stale
		}
		x.Value = link
	case link != "":
		return g.Command{}, c.Stale
	case in.Action == "policy":
		x.Value = in.Setting
	}

	return x, nil
}

func bindGroupInput(t devices.Ticket, key string, in GroupInput) (c.Command, error) {
	if !t.Scope.Valid() || t.Session == "" || t.Epoch == 0 ||
		!utf8.ValidString(t.Scope.Account) || !utf8.ValidString(t.Scope.Device) || !utf8.ValidString(t.Session) {
		return c.Command{}, c.Denied
	}
	if !privateHeaderValid(key, 512) || validateGroupWrite(in) != nil {
		return c.Command{}, c.Invalid
	}
	owner := c.Key{ID: t.Scope.Account, Generation: t.Scope.Generation}
	// Keep the existing encoding so a genuine retry binds to its old receipt.
	canonical, err := json.Marshal(struct {
		Ticket devices.Ticket
		Input  GroupInput
	}{t, in})
	if err != nil {
		return c.Command{}, c.Invalid
	}
	sum := sha256.Sum256(canonical)
	clear(canonical)
	cmd := c.Command{Actor: owner, ID: key, Kind: in.Operation, Resource: in.Group, ContentBinding: hex.EncodeToString(sum[:])}

	return cmd, nil
}

func (l *groupLease) WriteGroup(res g.Result) error {
	if !l.bound() || l.event == "" || l.seq == 0 || res.Next.ID != l.cmd.Resource ||
		res.Next.Version != l.in.Version+1 || res.Next.Last != l.seq ||
		l.cmd.Kind == "joinGroup" && !validGroupJoinStatus(res.Status) {
		return c.Stale
	}
	if err := l.domain.Save(l.cmd, res); err != nil {
		return err
	}
	l.status = res.Status
	return nil
}

func (l *groupLease) Record(r c.Receipt, changes []c.Change) error {
	if !l.complete(r) || r.EventID != l.event || r.Seq != l.seq {
		return c.Stale
	}
	return l.Transaction.Record(r, changes)
}

func (api M2API) commitGroup(ctx context.Context, t devices.Ticket, key, op string, body []byte, ports GroupPorts) (c.Receipt, string, error) {
	var empty c.Receipt
	if nilObjectDependency(ctx) || ctx.Err() != nil || api.DB == nil || nilObjectDependency(api.Authority) || ports.Open == nil {
		return empty, "", c.Unavailable
	}
	if !t.Scope.Valid() || t.Session == "" || t.Epoch == 0 {
		return empty, "", c.Denied
	}
	if !privateHeaderValid(key, 512) {
		return empty, "", c.Invalid
	}
	in, err := parseGroupInput(op, body)
	if err != nil || op == "previewGroup" {
		return empty, "", c.Invalid
	}
	owner := c.Key{ID: t.Scope.Account, Generation: t.Scope.Generation}
	if op == "createGroup" {
		if ports.CreateID == nil {
			return empty, "", c.Unavailable
		}
		in.Group, err = ports.CreateID(owner, key)
		if err != nil {
			return empty, "", searchWindowError(err)
		}
		if in.Group == "" {
			return empty, "", c.Unavailable
		}
	}
	cmd, err := bindGroupInput(t, key, in)
	if err != nil {
		return empty, "", err
	}
	var lease *groupLease
	atom := c.SQLAtom{DB: api.DB, Ctx: ctx, Access: api.Authority, Bind: func(tx *sql.Tx, base c.Transaction) c.Transaction {
		domain, err := ports.Open(ctx, tx)
		if err != nil || nilObjectDependency(domain) {
			return nil
		}
		lease = &groupLease{Transaction: base, domain: domain, ticket: t, cmd: cmd, in: in}
		return lease
	}}
	r, err := Write(atom, t, cmd)
	if err != nil {
		return empty, "", searchWindowError(err)
	}
	if lease == nil || !lease.complete(r) || r.EventID != lease.event || r.Seq != lease.seq {
		return empty, "", c.Stale
	}
	if op == "joinGroup" {
		if !validGroupJoinStatus(lease.status) {
			return empty, "", c.Stale
		}
		return r, lease.status, nil
	}
	return r, "", nil
}
