package m3flow

import (
	"context"
	"database/sql"
	"reflect"
	"strings"
	"sync/atomic"

	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/control"
	"ultratel.local/chat/internal/devices"
	"ultratel.local/chat/internal/identity"
)

// EntrySQL is a single-use alternative to prebound providers. The trusted
// Admit implementation verifies and consumes the exact signed proofs before
// constructing these rows. It alone resolves public device, address and phone
// claims to canonical references. Grant.Revalidate must recheck that mapping,
// the complete immutable evidence and all authorities in the supplied tx.
type EntrySQL struct {
	bound atomic.Bool
	// Bound by the private host after authenticating and committing this
	// exact admission. Recompute the request tag before exposing any rows.
	Witness    identity.EntryWitness
	Matches    func(context.Context, EntryEvidence) bool
	Flow       *identity.SQLFlowRows
	Enrollment *identity.SQLEnrollmentRows
	Workspace  *identity.SQLWorkspaceRows
	PIN        *control.SQLPINRows
	Refresh    *devices.SQLRefreshRows
	Extension  *EntryExtension
}

func (s *EntrySQL) single() bool {
	n := 0
	for _, present := range []bool{s.Flow != nil, s.Enrollment != nil, s.Workspace != nil, s.PIN != nil, s.Refresh != nil, s.Extension != nil} {
		if present {
			n++
		}
	}
	return n == 1 && (s.Extension == nil || s.Extension.single())
}

func (s *EntrySQL) selectGrant(cmd *EntryCommands, e EntryEvidence, fields map[string]any) *identity.EntryGrant {
	platform := identity.Platform(cmd.Platform)
	if !platform.Mobile() && !platform.Desktop() {
		return nil
	}
	if e.Operation != "unlock" && cmd.UnlockClass != "" {
		return nil
	}
	if s.Extension != nil {
		return s.Extension.selectGrant(cmd, e, fields)
	}
	flow, _ := fields["flow_id"].(string)
	switch e.Operation {
	case "startAuth", "cancelAuth":
		r := s.Flow
		if r == nil || r.Request.Platform != platform || r.Request.Device != r.Grant.Device || r.Request.FlowID == "" ||
			r.Vault.Environment != r.Grant.Environment || e.Bearer != "" {
			return nil
		}
		if e.Operation == "startAuth" {
			if e.Flow != "" || fields["purpose"] != string(r.Request.Purpose) || fields["platform"] != cmd.Platform {
				return nil
			}
		} else if !privateHeaderValid(e.Flow, 8192) || flow != r.Request.FlowID {
			return nil
		}
		cmd.Flow = r
		return &r.Grant
	case "sendOTP", "checkOTP":
		if !privateHeaderValid(e.Flow, 8192) || e.Bearer != "" {
			return nil
		}
		var rows *identity.SQLChallenge
		switch fields["purpose"] {
		case "signup", "new_owner":
			if s.Enrollment == nil || !platform.Mobile() {
				return nil
			}
			rows = &s.Enrollment.Challenge
			cmd.EnrollmentOTP = s.Enrollment
		case "login":
			if s.Workspace == nil || platform == "IP" || platform == "AN" || fields["channel"] != "email" {
				return nil
			}
			rows = &s.Workspace.Challenge
			cmd.Workspace.Rows = s.Workspace
		default:
			return nil
		}
		b := rows.Expected
		if rows.Vault.Environment != rows.Grant.Environment || rows.Request.Platform != platform ||
			rows.Request.Device != rows.Grant.Device || b.Device != rows.Request.Device || b.Purpose != rows.Request.Purpose ||
			b.FlowID != flow || flow != rows.Request.FlowID || fields["purpose"] != string(b.Purpose) ||
			fields["channel"] != string(b.Channel) || e.Operation == "checkOTP" && fields["challenge_id"] != b.ChallengeID {
			return nil
		}
		// A destination_ref may be a public alias; Revalidate must resolve it
		// to b.DestinationRef under the locked installation and flow.
		return &rows.Grant
	case "unlock":
		r := s.PIN
		if r == nil || r.Class != cmd.UnlockClass || r.Input.Info.Platform != platform || r.Input.Operation != e.Key || r.Input.Scope.Device != r.Grant.Device ||
			r.Vault.Environment != r.Grant.Environment || r.Revision == 0 || r.Revision > 9007199254740991 ||
			r.ControlRevision == 0 || r.ControlRevision >= 9007199254740991 || r.Acquire == nil || r.Apply == nil ||
			fields["revision"] != int64(r.ControlRevision) || r.FlowID != flow {
			return nil
		}
		switch cmd.UnlockClass {
		case "session":
			if flow != "" || e.Flow != "" || !privateHeaderValid(e.Bearer, 8192) || r.Input.NewSession != "" ||
				r.Input.Current.Scope != r.Input.Scope {
				return nil
			}
		case "qr", "login":
			if flow == "" || !privateHeaderValid(e.Flow, 8192) || e.Bearer != "" || r.Input.NewSession == "" ||
				r.Input.Current != (devices.Ticket{}) ||
				r.Flows.Environment != r.Grant.Environment || platform == "IP" || platform == "AN" ||
				cmd.UnlockClass == "qr" && !platform.Desktop() {
				return nil
			}
		default:
			return nil
		}
		cmd.PIN = r
		return &r.Grant
	case "refreshLocked":
		r := s.Refresh
		if r == nil || !r.Ticket.Scope.Valid() || r.Ticket.Epoch == 0 || r.Ticket.Session == "" || r.Ticket.Scope.Device != r.Grant.Device || r.Platform != platform || r.Vault.Environment != r.Grant.Environment ||
			r.Revision == 0 || r.Revision > 9007199254740991 || r.ControlRevision == 0 || r.ControlRevision >= 9007199254740991 ||
			r.Rotate == nil || e.Flow != "" || !privateHeaderValid(e.Bearer, 8192) {
			return nil
		}
		cmd.Refresh = r
		return &r.Grant
	}
	return nil
}

// BindSQL runs after admission and before OTP staging, projections and guards.
// It does not consume an additional proof or own Release on any error path.
func (l *EntryLease) BindSQL(ctx context.Context, db *sql.DB, env string, e EntryEvidence) error {
	if l == nil {
		return c.Unavailable
	}
	if l.SQL == nil {
		return nil
	}
	rows := l.SQL
	l.SQL = nil
	// Copying an EntryLease must not duplicate the verified provider or let
	// a recursive matcher arm the same rows for another dispatch.
	if !rows.bound.CompareAndSwap(false, true) || missingEntryProvider(ctx) || ctx.Err() != nil || db == nil || l.Release == nil || l.Current == nil ||
		l.Restart != nil || l.Read != nil || l.DispatchOTP != nil || !rows.single() || rows.Matches == nil ||
		l.Operation != e.Operation || l.Key != e.Key || rows.Witness.Receipt || rows.Witness.Environment != env ||
		rows.Witness.Action != e.Operation || rows.Witness.Operation != e.Key || !l.Current() || ctx.Err() != nil ||
		!rows.Matches(ctx, e) || !l.Current() || ctx.Err() != nil {
		return c.Unavailable
	}
	if rows.Extension != nil && rows.Extension.Restart != nil {
		r, w := rows.Extension.Restart, rows.Witness
		if w.Device != r.Pin.Original.Scope.Device || w.Installation != r.Pin.Installation || w.ControlRevision != 0 {
			return c.Denied
		}
		switch w.RestartRead {
		case "inspect":
			if e.Operation != "restart" || r.Fresh == nil || r.Dispatch != nil || r.Recovery != nil {
				return c.Denied
			}
		case "recover":
			if r.Recovery == nil || r.Dispatch != nil || r.Fresh != nil {
				return c.Denied
			}
		case "":
			if e.Operation != "restartAccount" || r.Dispatch == nil || r.Fresh != nil || r.Recovery != nil {
				return c.Denied
			}
		default:
			return c.Denied
		}
		return rows.Extension.bindRestart(ctx, db, env, e, l)
	}
	if l.Commands == nil {
		return c.Unavailable
	}
	current := l.Current
	live := func(call context.Context) bool {
		return !missingEntryProvider(call) && ctx.Err() == nil && call.Err() == nil && current() && ctx.Err() == nil && call.Err() == nil
	}
	method := "POST"
	if e.Operation == "changeIdentity" {
		method = "PATCH"
	}
	cmd := *l.Commands
	if !live(ctx) || !sessionEnvironment.MatchString(env) || l.Operation != e.Operation || l.Key != e.Key ||
		cmd.Operation != e.Operation || cmd.Key != e.Key || e.Method != method || e.Receipt != "" ||
		!privateHeaderValid(e.Device, 8192) || !privateHeaderValid(e.Key, 256) {
		return c.Denied
	}
	// Reject competing or typed-nil providers, even in a different command slot.
	skeleton := EntryCommands{Operation: cmd.Operation, Key: cmd.Key, Platform: cmd.Platform, UnlockClass: cmd.UnlockClass}
	if !reflect.DeepEqual(cmd, skeleton) {
		return c.Denied
	}
	path := map[string]string{"startAuth": "/v1/auth/start", "cancelAuth": "/v1/auth/cancel",
		"sendOTP": "/v1/auth/otp/send", "checkOTP": "/v1/auth/otp/check", "unlock": "/v1/access/unlock",
		"refreshLocked": "/v1/access/control", "createQR": "/v1/auth/qr", "approveQR": "/v1/auth/qr/approve",
		"claimQR": "/v1/auth/qr/claim", "beginEdit": "/v1/profile/edits", "changeIdentity": "/v1/profile"}[e.Operation]
	origin, ok := strings.CutSuffix(e.AbsoluteURI, path)
	if path == "" || !ok || !validSessionOrigin(origin) {
		return c.Denied
	}
	fields, err := e.commandFields()
	if err != nil {
		return c.Invalid
	}
	selected := rows.selectGrant(&cmd, e, fields)
	w := rows.Witness
	if selected == nil || selected.Environment != env || selected.Action != e.Operation || selected.Operation != e.Key ||
		selected.Revalidate == nil || selected.Until.IsZero() || !sessionEnvironment.MatchString(selected.ClaimID) ||
		selected.ClaimID != w.ClaimID || selected.Device != w.Device || selected.Installation != w.Installation ||
		selected.Binding != w.Binding || selected.Until != w.Until || selected.FlowUntil != w.FlowUntil || w.ValidUntil != w.Until ||
		!sessionEnvironment.MatchString(selected.Device) || !sessionEnvironment.MatchString(selected.Installation) ||
		!sessionEnvironment.MatchString(selected.Binding) || selected.ClaimID == e.Key || !live(ctx) {
		return c.Denied
	}
	previous := w.ControlRevision
	switch {
	case rows.PIN != nil:
		if previous != rows.PIN.ControlRevision {
			return c.Denied
		}
	case rows.Refresh != nil:
		if previous != rows.Refresh.ControlRevision {
			return c.Denied
		}
	case rows.Extension != nil && rows.Extension.Access != nil:
		if previous != rows.Extension.Access.ControlRevision {
			return c.Denied
		}
	case previous != 0:
		return c.Denied
	}
	revalidate := selected.Revalidate
	selected.Revalidate = func(call context.Context, tx *sql.Tx) error {
		if tx == nil || !live(call) || revalidate(call, tx) != nil || !live(call) {
			return identity.Denied
		}
		return nil
	}
	grant := *selected
	read := grant.Read
	if x := rows.Extension; x != nil && x.Access != nil {
		// Use the exact provider instance that will receive Give and Release.
		read = x.Access.ReadControl
	} else if previous != 0 {
		read = func(call context.Context, db *sql.DB) (map[string]any, error) {
			return grant.ReadControl(call, db, previous)
		}
	}
	l.Commands = &cmd
	var used atomic.Bool
	l.Read = func(call context.Context) (map[string]any, error) {
		if !used.CompareAndSwap(false, true) || !live(call) {
			return nil, c.Unavailable
		}
		reply, err := read(call, db)
		if err != nil || !live(call) {
			return nil, c.Unavailable
		}
		return reply, nil
	}
	return nil
}
