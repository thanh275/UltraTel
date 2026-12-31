package m4flow

import (
	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
	"ultratel.local/chat/internal/rtc"
)

type protectedAuthority struct {
	Authority
	transport *rtc.Transport
}

func (p *protectedAuthority) Commit(cmd c.Command, d Delta) (string, error) {
	var first error
	for _, f := range d.Drop {
		if err := p.transport.Drop(f); err != nil && first == nil {
			first = err
		}
	}
	if first != nil {
		return "", first
	}
	return p.Authority.Commit(cmd, d)
}

// NewProtectedLedger requires lock order Ledger -> Transport. The resolver and
// adapter must never use the ledger or synchronously call back into either
// component. The feed must deliver callbacks asynchronously after locks are
// released. A failed installation requires a fresh grant epoch.
func NewProtectedLedger(source Authority, feed TransportFeed, adapter rtc.MediaAdapter, resolve rtc.TransportResolver) (*Ledger, func(), error) {
	if source == nil || feed == nil {
		return nil, nil, c.Unavailable
	}
	transport, err := rtc.NewTransport(adapter, resolve)
	if err != nil {
		return nil, nil, err
	}
	return NewLinkedLedger(&protectedAuthority{Authority: source, transport: transport}, feed)
}

// InstallIssued installs only the committed grant while excluding newer grants.
func (l *Ledger) InstallIssued(t devices.Ticket, cmd c.Command) error {
	if l == nil || l.source == nil || cmd.Kind != "issueCallGrant" {
		return c.Invalid
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	p, ok := l.source.(*protectedAuthority)
	if !ok || p == nil || p.transport == nil {
		return c.Unavailable
	}
	prev, ok := l.seen[opKey{cmd.Actor, cmd.ID}]
	if !ok || prev.Receipt.Command != cmd || prev.Session != t.Session || prev.Device != t.Scope.Device {
		return c.Stale
	}
	s, err := l.source.Resolve(t, cmd)
	if err != nil {
		return err
	}
	l.populate(&s)
	a := s.Actor
	x, ok := l.active[cmd.Resource]
	if !ok || a.Ticket != t || a.Key() != cmd.Actor || !s.Ready || !s.LegProof || !x.Own(a) || !valid(s, x) {
		return c.Denied
	}
	auth := x.Authority(a, s.room(x.Room), s.Directory)
	g, ok := l.issued[auth.Binding]
	if !ok || g.operation != cmd || !g.Issued.Equal(prev.Receipt.At) {
		return c.Stale
	}
	return p.transport.Permit(g.Grant)
}

// AdmitTrack checks the authenticated channel against the protected transport.
func (l *Ledger) AdmitTrack(g rtc.Grant, v rtc.Metrics, t rtc.Track) error {
	if l == nil {
		return c.Unavailable
	}
	p, ok := l.source.(*protectedAuthority)
	if !ok || p == nil || p.transport == nil {
		return c.Unavailable
	}
	return p.transport.AdmitTrack(g, v, t)
}
