package m3flow

import (
	"context"
	"database/sql"
	"reflect"

	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/control"
	"ultratel.local/chat/internal/devices"
	"ultratel.local/chat/internal/identity"
)

// Enrollment is the trusted registration writer on the same primary.
type Enrollment interface {
	CommitRegistration(ctx context.Context, flow, op string) error
}

// EntryCommands is server-only, constructed after authentication of the exact
// immutable operation, action and input. UnlockClass (session, qr or login)
// and Platform come exclusively from verified server state, never wire fields.
// Each provider must revalidate all immutable signed fields, including the
// operation, action, purpose, flow, target, revision, proof and credential
// envelopes, and check platform, generation, claims, expiry and revocation
// under transaction locks. Reject stale state and replay, and atomically
// journal the outcome with the mutation. Edit OTPs use the challenge revision.
// Successful checkOTP must return the locked owner revision for changeIdentity
// and bind its single-use authorization to the updated challenge and owner.
// Login
// email OTPs use Mobile for IP/AN and Workspace for PA/TA/MC/WN/WB.
// Only IP/AN login unlocks use Access. Fresh actions use Run exclusively
// on the supplied primary, without fallback or reconciliation. Never retry, log
// private inputs or deliver externally. Read PIN and refresh outcomes later
// from the authoritative journal, including after an ambiguous commit.
type EntryCommands struct {
	Operation, Key        string
	UnlockClass, Platform string
	Flow                  identity.FlowRows
	EnrollmentOTP         identity.EnrollmentOTPRows
	Mobile                identity.MobileMail
	Workspace             identity.WorkspaceMail
	EditOTP               control.EditChallenge
	Change                control.EditCommit
	Link                  identity.LinkRows
	Edit                  control.EditRows
	Enrollment            Enrollment
	Access                control.MobileAccess
	PIN                   control.BoundPINRows
	Refresh               devices.RefreshRows
}

func missingEntryProvider(x any) bool {
	v := reflect.ValueOf(x)
	switch v.Kind() {
	case reflect.Invalid:
		return true
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Ptr, reflect.Slice:
		return v.IsNil()
	}
	return false
}

type beginEditRows struct {
	rows    control.EditRows
	key     string
	purpose identity.Purpose
}

func (b beginEditRows) LockEdit(ctx context.Context, tx *sql.Tx, key string) (control.EditInput, error) {
	if key != b.key {
		return control.EditInput{}, identity.Denied
	}
	x, err := b.rows.LockEdit(ctx, tx, key)
	if err != nil {
		return control.EditInput{}, err
	}
	if x.Begin == nil || x.Finish != nil || x.Request.Purpose != b.purpose {
		return control.EditInput{}, identity.Denied
	}
	return x, nil
}

func (b beginEditRows) SaveEdit(ctx context.Context, tx *sql.Tx, key string, w control.EditWrite) (int64, error) {
	if key != b.key || w.Create == nil || w.Queue == nil || w.Attempt != nil || w.Commit != nil ||
		w.Create.Request.Purpose != b.purpose || w.Queue.Scope.Purpose != b.purpose {
		return 0, identity.Denied
	}
	return b.rows.SaveEdit(ctx, tx, key, w)
}

// Run dispatches one authenticated, parsed entry operation without retry.
func (a EntryCommands) Run(ctx context.Context, db *sql.DB, op, key string, fields map[string]any) error {
	if missingEntryProvider(ctx) || db == nil || ctx.Err() != nil {
		return c.Unavailable
	}
	id, _ := fields["operation_id"].(string)
	if op == "" || key == "" || a.Operation != op || a.Key != key || id != key {
		return c.Denied
	}
	purpose, _ := fields["purpose"].(string)
	flow, _ := fields["flow_id"].(string)
	var err error
	switch op {
	case "startAuth", "cancelAuth":
		if op == "startAuth" && purpose != "login" && purpose != "signup" && purpose != "new_owner" {
			return c.Denied
		}
		if missingEntryProvider(a.Flow) {
			return c.Unavailable
		}
		err = identity.CommitFlow(ctx, db, a.Flow, key)
	case "sendOTP", "checkOTP":
		switch purpose {
		case "signup", "new_owner":
			if missingEntryProvider(a.EnrollmentOTP) {
				return c.Unavailable
			}
			err = identity.RunEnrollmentOTP(ctx, db, a.EnrollmentOTP, key)
		case "login":
			if fields["channel"] != "email" {
				return c.Denied
			}
			switch a.Platform {
			case "IP", "AN":
				err = a.Mobile.Run(ctx, db, key)
			case "PA", "TA", "MC", "WN", "WB":
				err = a.Workspace.Run(ctx, db, key)
			default:
				return c.Denied
			}
		case "change_phone", "change_email", "change_open", "change_erase":
			err = a.EditOTP.Run(ctx, db, key)
		default:
			return c.Denied
		}
	case "createQR", "approveQR", "claimQR":
		if missingEntryProvider(a.Link) {
			return c.Unavailable
		}
		err = identity.CommitLink(ctx, db, a.Link, key)
	case "beginEdit":
		switch purpose {
		case "change_phone", "change_email", "change_open", "change_erase":
		default:
			return c.Denied
		}
		if missingEntryProvider(a.Edit) {
			return c.Unavailable
		}
		rows := beginEditRows{rows: a.Edit, key: key, purpose: identity.Purpose(purpose)}
		err = control.RunAccountEdit(ctx, db, rows, key)
	case "changeIdentity":
		revision, ok := fields["revision"].(int64)
		if flow == "" || !ok || revision <= 0 || revision >= 9007199254740991 || fields["proof"] == nil {
			return c.Denied
		}
		envelopes, present := fields["credential_envelopes"]
		switch purpose {
		case "change_phone", "change_email":
			if present {
				return c.Denied
			}
		case "change_open", "change_erase":
			if !present || envelopes == nil {
				return c.Denied
			}
		default:
			return c.Denied
		}
		err = a.Change.Run(ctx, db, key)
	case "register":
		if flow == "" {
			return c.Denied
		}
		if missingEntryProvider(a.Enrollment) {
			return c.Unavailable
		}
		err = a.Enrollment.CommitRegistration(ctx, flow, key)
	case "unlock":
		switch a.UnlockClass {
		case "session":
			if _, present := fields["flow_id"]; present {
				return c.Denied
			}
		case "qr", "login":
			if flow == "" {
				return c.Denied
			}
		default:
			return c.Denied
		}
		if a.UnlockClass == "login" {
			switch a.Platform {
			case "IP", "AN":
				err = a.Access.Run(ctx, db, key)
			case "PA", "TA", "MC", "WN", "WB":
			default:
				return c.Denied
			}
			if a.Platform == "IP" || a.Platform == "AN" {
				break
			}
		}
		if missingEntryProvider(a.PIN) {
			return c.Unavailable
		}
		_, err = control.CommitBoundPIN(ctx, db, a.PIN, key)
	case "refreshLocked":
		if missingEntryProvider(a.Refresh) {
			return c.Unavailable
		}
		_, _, err = devices.CommitLockedRefresh(ctx, db, a.Refresh, key)
	default:
		return c.Denied
	}
	if ctx.Err() != nil {
		return c.Unavailable
	}
	switch err {
	case nil:
		return nil
	case c.Stale, identity.Stale:
		return c.Stale
	case c.Denied, identity.Denied, identity.Expired, identity.Limited:
		return c.Denied
	default:
		return c.Unavailable
	}
}
