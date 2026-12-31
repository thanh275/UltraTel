package host

import (
	"context"
	"database/sql"
	"strings"
	"sync/atomic"

	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/control"
	"ultratel.local/chat/internal/identity"
	"ultratel.local/chat/internal/m3flow"
)

type OTPServices struct {
	Resolve func(context.Context, string, m3flow.EntryEvidence) (OTPClaim, error)
	Verify  OTPVerifier
	Send    OTPDispatcher
}

// BindOTP requires the same primary used by TryEntry. Trusted admission and
// row callbacks must recheck the authenticated operation under transaction
// locks. Provider callbacks must recheck authorization at every provider call.
func BindOTP(db *sql.DB, environment string, base m3flow.EntryRoutes, services OTPServices) (m3flow.EntryRoutes, error) {
	v, s := services.Verify, services.Send
	g, m := v.Google, s.Mail
	account, ok := strings.CutSuffix(v.Account, "@"+g.Project+".iam.gserviceaccount.com")
	if db == nil || v.DB != db || s.DB != db || !originEnvironment.MatchString(environment) ||
		v.Environment != environment || s.Environment != environment ||
		base.Admit == nil || services.Resolve == nil ||
		v.Current == nil || v.MailKey == nil || v.ReplayKey == nil || v.Number == nil ||
		s.Current == nil || s.MailKey == nil || s.Address == nil ||
		g.Environment != environment || g.Project != firebaseProjectID || !googleProject.MatchString(g.Project) ||
		g.Issue == nil || g.Current == nil || !ok || !phoneServiceAccount.MatchString(account) ||
		m.Environment != environment || m.Current == nil || m.Allowed == nil || m.Fetch == nil ||
		!sesMailbox(m.Sender) || !sesConfigSet.MatchString(m.ConfigurationSet) {
		return m3flow.EntryRoutes{}, c.Unavailable
	}
	routes := base
	routes.Admit = func(ctx context.Context, env string, evidence m3flow.EntryEvidence) (out m3flow.EntryLease, failure error) {
		if ownerNil(ctx) || ctx.Err() != nil || env != environment {
			return m3flow.EntryLease{}, c.Unavailable
		}
		lease, err := base.Admit(ctx, env, evidence)
		// Even if a local issuer panics after admission, return only its
		// release handle. TryEntry owns the single release on every path.
		defer func() {
			if recover() != nil {
				failure = c.Unavailable
			}
			if failure != nil {
				out = m3flow.EntryLease{Release: lease.Release}
			}
		}()
		if err != nil {
			return lease, err
		}
		if ctx.Err() != nil || lease.Current == nil || !lease.Current() || ctx.Err() != nil {
			return lease, c.Denied
		}
		if lease.DispatchOTP != nil {
			return m3flow.EntryLease{Release: lease.Release}, c.Denied
		}
		if err := lease.BindSQL(ctx, db, env, evidence); err != nil {
			return m3flow.EntryLease{Release: lease.Release}, err
		}
		op, key := evidence.Operation, evidence.Key
		switch op {
		case "beginEdit", "sendOTP", "checkOTP":
		default:
			if !lease.Current() || ctx.Err() != nil {
				return lease, c.Unavailable
			}
			return lease, nil
		}
		// TryEntry owns Release, including when admission fails.
		failed := m3flow.EntryLease{Release: lease.Release}
		if lease.Operation != op || lease.Key != key || !identity.ValidOTPOperation(op, key) ||
			lease.Commands == nil || lease.Commands.Operation != op || lease.Commands.Key != key ||
			lease.Restart != nil || lease.Read == nil || lease.Release == nil || lease.Current == nil {
			return failed, c.Unavailable
		}
		originalCurrent, read := lease.Current, lease.Read
		live := func(callCtx context.Context) bool {
			return !ownerNil(callCtx) && ctx.Err() == nil && callCtx.Err() == nil &&
				originalCurrent() && ctx.Err() == nil && callCtx.Err() == nil
		}
		if !live(ctx) {
			return failed, c.Unavailable
		}
		resolved, release, limitErr := lease.Bound(ctx, nil)
		if limitErr != nil {
			return failed, limitErr
		}
		defer release()
		claim, err := services.Resolve(resolved, env, evidence)
		if !live(resolved) || err != nil || claim.Environment != env || claim.Action != op ||
			claim.Operation != key || claim.Current == nil {
			return failed, c.Unavailable
		}
		b := claim.Binding
		for _, id := range []string{b.FlowID, b.Device, b.DestinationRef, b.ChallengeID} {
			if !otpBudgetID.MatchString(id) {
				return failed, c.Unavailable
			}
		}
		if op != "checkOTP" && (claim.PerDevice <= 0 || claim.PerDestination <= 0) {
			return failed, c.Unavailable
		}
		// Refuse mismatched resolutions before staging an external proof.
		if rows, ok := lease.Commands.EnrollmentOTP.(*identity.SQLEnrollmentRows); ok && (rows == nil || rows.Challenge.Expected != b) {
			return failed, c.Unavailable
		}
		if rows, ok := lease.Commands.Workspace.Rows.(*identity.SQLWorkspaceRows); ok && (rows == nil || rows.Challenge.Expected != b) {
			return failed, c.Unavailable
		}
		if rows, ok := lease.Commands.Mobile.Source.(*identity.SQLMobileMail); ok {
			if rows == nil {
				return failed, c.Unavailable
			}
			k := rows.Key
			expected := identity.Binding{FlowID: k.Request.FlowID, Device: k.Request.Device, DestinationRef: k.Owner.MailRef, ChallengeID: k.ChallengeID, Purpose: identity.Login, Channel: identity.Mail}
			if expected != b {
				return failed, c.Unavailable
			}
		}
		if rows, ok := lease.Commands.Edit.(*control.SQLEditRows); ok && (rows == nil || rows.Expected != b) {
			return failed, c.Unavailable
		}
		if rows, ok := lease.Commands.EditOTP.Rows.(*control.SQLEditRows); ok && (rows == nil || rows.Expected != b) {
			return failed, c.Unavailable
		}
		proof, err := m3flow.OTPFields(evidence, b)
		if err != nil {
			return failed, c.Unavailable
		}
		// Keep both guards active through the transaction and delivery. Only
		// request-scoped callbacks retain the context, never the raw evidence.
		claimCurrent := claim.Current
		current := func(callCtx context.Context) bool {
			return live(callCtx) && claimCurrent(callCtx, key, b) && live(callCtx)
		}
		claim.Current = func(callCtx context.Context, operation string, binding identity.Binding) bool {
			return operation == key && binding == b && current(callCtx)
		}
		if !current(ctx) {
			return failed, c.Unavailable
		}
		cmd := *lease.Commands
		switch {
		case b.Purpose == identity.Login && (cmd.Platform == "IP" || cmd.Platform == "AN"):
			err = bindMobileOTP(&cmd, claim)
		case b.Purpose == identity.Signup || b.Purpose == identity.Replace || b.Purpose == identity.Login:
			err = bindEnrollOTP(&cmd, claim)
		default:
			err = bindEditOTP(&cmd, claim)
		}
		if err != nil || !current(ctx) {
			return failed, c.Unavailable
		}
		if op == "checkOTP" {
			verify := services.Verify
			verify.Current = func(callCtx context.Context, operation string, binding identity.Binding) bool {
				return operation == key && binding == b && current(callCtx) &&
					v.Current(callCtx, operation, binding) && current(callCtx)
			}
			verify.Google.Current = func(callCtx context.Context, environment, project, capability string) bool {
				return environment == env && project == g.Project && capability == "verify-phone" &&
					current(callCtx) && g.Current(callCtx, environment, project, capability) && current(callCtx)
			}
			// Stage once after authentication, before Run opens its transaction.
			verifyCtx, stop, limitErr := lease.Bound(resolved, nil)
			if limitErr != nil {
				return failed, limitErr
			}
			defer stop()
			if !current(verifyCtx) {
				return failed, c.Unavailable
			}
			err = verify.Stage(verifyCtx, claim.Operation, claim.Binding, proof)
			if !current(verifyCtx) || err != nil {
				return failed, c.Unavailable
			}
		}
		lease.Commands = &cmd
		lease.Current = func() bool { return current(ctx) }
		var used, ready, sent atomic.Bool
		lease.Read = func(callCtx context.Context) (map[string]any, error) {
			if !used.CompareAndSwap(false, true) || !current(callCtx) {
				return nil, c.Unavailable
			}
			result, err := read(callCtx)
			if !current(callCtx) || err != nil || m3flow.OTPReceipt(op, b, result) != nil || !current(callCtx) {
				return nil, c.Unavailable
			}
			delivery, finish, limitErr := lease.Bound(callCtx, result)
			if limitErr != nil {
				return nil, limitErr
			}
			defer finish()
			if !current(delivery) {
				return nil, c.Unavailable
			}
			ready.Store(true)
			return result, nil
		}
		if !current(ctx) {
			return failed, c.Unavailable
		}
		if op != "checkOTP" {
			lease.DispatchOTP = func(callCtx context.Context) error {
				if !ready.Load() || !sent.CompareAndSwap(false, true) || !current(callCtx) {
					return c.Denied
				}
				send := services.Send
				send.Current = func(providerCtx context.Context, binding identity.Binding) bool {
					return binding == b && current(providerCtx) && s.Current(providerCtx, binding) && current(providerCtx)
				}
				send.Mail.Current = func(providerCtx context.Context) bool {
					return current(providerCtx) && m.Current(providerCtx) && current(providerCtx)
				}
				// Only the committed, matching issuance receipt permits dispatch.
				handoff, stop, limitErr := lease.Bound(callCtx, nil)
				if limitErr != nil {
					return limitErr
				}
				defer stop()
				if !current(handoff) {
					return c.Unavailable
				}
				if err := send.Dispatch(handoff, key, b); err != nil || !current(handoff) {
					return c.Unavailable
				}
				return nil
			}
		}
		return lease, nil
	}
	return routes, nil
}
