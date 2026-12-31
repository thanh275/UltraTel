package host

import (
	"context"

	"ultratel.local/chat/internal/identity"
	"ultratel.local/chat/internal/m3flow"
	"ultratel.local/chat/internal/restart"
)

type RestartTurn uint8

const (
	InspectRestart RestartTurn = iota + 1
	RecoverRestart
	DispatchRestart
)

// PrepareRestartDispatch is invoked solely by the separately authorized
// supervisor. No successful inspection implicitly reaches this transition.
func PrepareRestartDispatch(ctx context.Context, s restart.SQLAuthority) error {
	return s.ClaimDispatch(ctx)
}

// AttachRestartSQL is called after authenticated admission, before BindSQL
// and the host's quota guard. The live callback must validate the exact
// installation, binding and mode-specific head through delivery.
func AttachRestartSQL(ctx context.Context, l *m3flow.EntryLease, s restart.SQLAuthority, mode RestartTurn, services restart.CutoverServices) error {
	if ownerNil(ctx) || ctx.Err() != nil || l == nil || l.SQL != nil || l.DispatchOTP != nil || l.Restart != nil || l.Commands != nil || l.Read != nil || l.Release == nil || l.Current == nil || !l.Current() ||
		l.Key != s.Pin.Original.Operation || l.Operation != "restart" && l.Operation != "restartAccount" || ctx.Err() != nil ||
		s.Current == nil || !s.Current(ctx, s.Pin) || !l.Current() || ctx.Err() != nil || s.Environment != "staging" || s.Registry.Environment != s.Environment || s.ClaimID == "" || s.ClaimID == l.Key || !s.Pin.Original.Scope.Valid() {
		return identity.Denied
	}
	leaseCurrent, headCurrent := l.Current, s.Current
	s.Current = func(call context.Context, p restart.RecoveryPin) bool {
		return !ownerNil(call) && p == s.Pin && ctx.Err() == nil && call.Err() == nil && leaseCurrent() && headCurrent(call, p) && leaseCurrent() && ctx.Err() == nil && call.Err() == nil
	}
	// Only the distinct supervisor transition can use PermitDispatch.
	// Read leases retain no primary, write cipher or cutover capability.
	s.PermitDispatch = nil
	if mode != DispatchRestart {
		s.Primary, s.Seal, s.Registry.Seal = nil, nil, nil
		if mode == RecoverRestart {
			s.Order = nil
		}
	}
	r := &m3flow.EntryRestart{Pin: s.Pin, Key: l.Key, Current: s.Current, ReceiptRef: s.ReceiptReference}
	switch mode {
	case InspectRestart:
		if l.Operation != "restart" {
			return identity.Denied
		}
		fresh, err := s.Fresh()
		if err != nil {
			return err
		}
		r.Fresh = &fresh
	case RecoverRestart:
		read, err := s.Recovery()
		if err != nil {
			return err
		}
		r.Recovery = &read
	case DispatchRestart:
		if l.Operation != "restartAccount" {
			return identity.Denied
		}
		write, err := s.Dispatch(services)
		if err != nil {
			return err
		}
		r.ReceiptRef = s.DispatchReference
		r.Dispatch = &write
	default:
		return identity.Denied
	}
	if !s.Current(ctx, s.Pin) {
		return identity.Denied
	}
	l.SQL = &m3flow.EntrySQL{Extension: &m3flow.EntryExtension{Restart: r, RestartEnvironment: s.Environment}}
	return nil
}

// AttachRoomRestart supplies the authenticated room and epoch writers for
// a dispatch that already owns the exact recovery pin. Deciding whether to
// dispatch belongs to the separate supervisor, never the inspection route.
func (v RoomSQL) AttachRoomRestart(ctx context.Context, l *m3flow.EntryLease, s restart.SQLAuthority, base restart.CutoverServices) error {
	if !chatContextLive(ctx) || l == nil || l.Current == nil || l.Key != s.Pin.Original.Operation || l.Operation != "restartAccount" || l.Release == nil ||
		s.Primary == nil || s.Primary == s.ReadOnly || s.ReadOnly == nil || s.Current == nil || !l.Current() || !s.Current(ctx, s.Pin) || !l.Current() || !chatContextLive(ctx) {
		return identity.Denied
	}
	rows, err := v.Rows(ctx, s.Primary, s.Environment)
	if err != nil || !l.Current() || !chatContextLive(ctx) {
		return identity.Unavailable
	}
	services, err := (m3flow.GroupRows{Rooms: rows, CreateID: v.CreateID, PrepareEpoch: v.PrepareEpoch}).BindCutover(base)
	if err != nil {
		return err
	}
	return AttachRestartSQL(ctx, l, s, DispatchRestart, services)
}
