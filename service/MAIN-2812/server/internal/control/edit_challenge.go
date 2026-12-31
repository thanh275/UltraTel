package control

import (
	"context"
	"database/sql"
	"time"

	"ultratel.local/chat/internal/devices"
	"ultratel.local/chat/internal/identity"
)

type EditChallenge struct {
	Rows EditChallengeRows
}

type EditChallengeInput struct {
	Operation, Action string
	Registry          devices.Registry
	Actor             devices.Ticket
	At, Until         time.Time
	Request           identity.Request
	Target            string
	Record            EditRecord
	Binding           identity.Binding
	Expires           time.Time
	Version, Latest   uint64
	ChallengeID       string
	Limits            identity.Limits
	Budget            identity.Budget
	OTP               identity.OTPAuthority
}

type EditChallengeWrite struct {
	Record    EditRecord
	Version   uint64
	Queue     *identity.Dispatch
	Authorize bool
}

// LockEditChallenge claims the exact authenticated, unused operation and locks
// its action, request, binding, target, actor, registry and latest committed
// Begin record. Verify immutable flow provenance, live unlock grant, challenge
// metadata and all revisions. Supply canonical time and transaction-bound
// authorities only. Reserve globally unique challenge IDs and budgets in tx.
// SaveEditChallenge CASes the locked version and all associated revisions,
// advancing the record exactly one revision. JournalEditChallenge consumes the
// operation and journals that revision, staging only Queue for sendOTP or a
// one-use changeIdentity authorization for Authorize, bound to the exact grant,
// actor, target, challenge and new revision. Recheck all applicable deadlines,
// revocations and revisions at commit using canonical time, returned to Run.
// Keep proof consumption, reservations and effects in tx. Never deliver, retry,
// retain authorities or end the transaction.
type EditChallengeRows interface {
	LockEditChallenge(context.Context, *sql.Tx, string) (EditChallengeInput, error)
	SaveEditChallenge(context.Context, *sql.Tx, string, EditChallengeWrite) (int64, error)
	JournalEditChallenge(context.Context, *sql.Tx, string, EditChallengeWrite) (time.Time, error)
}

func (e EditChallenge) Run(ctx context.Context, db *sql.DB, operation string) error {
	if missingEditValue(ctx) || db == nil || missingEditValue(e.Rows) || ctx.Err() != nil {
		return identity.Unavailable
	}
	if operation == "" {
		return identity.Denied
	}
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return identity.Unavailable
	}
	defer tx.Rollback()
	ctx, run := editContext(ctx)
	defer run.release()
	x, err := e.Rows.LockEditChallenge(ctx, tx, operation)
	if err != nil || ctx.Err() != nil {
		return identity.Unavailable
	}
	r, a, at := x.Request, x.Actor, x.At
	g := x.Record.Grant
	m, ok := x.Registry.Machines[r.Device]
	if x.Operation != operation || (x.Action != "sendOTP" && x.Action != "checkOTP") ||
		at.IsZero() || !at.Before(x.Until) || !at.Before(r.Until) || !at.Before(g.Until) ||
		x.Record.Request != r || r.FlowID == "" || r.Device == "" || r.Device != a.Scope.Device ||
		!ok || m.ID != r.Device || m.Info.Platform != r.Platform || m.Session != a.Session ||
		m.Epoch != a.Epoch || a.Session == "" || a.Epoch == 0 || !x.Registry.Authorize(a, at) ||
		g.Owner != x.Registry.Owner || g.Device != r.Device || g.Session != a.Session ||
		g.Epoch != a.Epoch || g.Purpose != r.Purpose || g.FlowID != r.FlowID ||
		!g.Until.Equal(r.Until) || g.Target != x.Target {
		return identity.Denied
	}
	if x.Version == 0 || x.Version != x.Latest || x.Version == ^uint64(0) {
		return identity.Stale
	}
	scope := identity.Binding{FlowID: r.FlowID, Device: r.Device, Purpose: r.Purpose,
		Channel: identity.Mail, DestinationRef: x.Target, ChallengeID: x.Record.Scope.ChallengeID}
	switch r.Purpose {
	case identity.Phone:
		scope.Channel = identity.SMS
	case identity.Email:
	case identity.OpenPIN, identity.ErasePIN:
		scope.DestinationRef = x.Registry.Owner.MailRef
	default:
		return identity.Denied
	}
	if scope.DestinationRef == "" || scope.ChallengeID == "" || x.Record.Scope != scope ||
		x.Binding != scope || x.Record.Flow.Step() != scope.Channel ||
		!x.Record.Flow.MatchesDevice(r.Device, r.Platform) || x.Expires.IsZero() || x.Expires.After(r.Until) {
		return identity.Denied
	}
	w := EditChallengeWrite{Record: x.Record, Version: x.Version}
	denied := false
	deadline := x.Expires
	if x.Action == "sendOTP" {
		if missingEditValue(x.Budget) {
			return identity.Unavailable
		}
		if x.ChallengeID == "" || x.ChallengeID == scope.ChallengeID || x.OTP != nil {
			return identity.Denied
		}
		d, issueErr := w.Record.Flow.Issue(at, scope.Channel, x.ChallengeID, x.Limits, x.Budget)
		if ctx.Err() != nil {
			return identity.Unavailable
		}
		if issueErr != nil {
			switch issueErr {
			case identity.Denied, identity.Limited, identity.Expired, identity.Stale:
				return issueErr
			default:
				return identity.Unavailable
			}
		}
		scope.ChallengeID = x.ChallengeID
		if d.Scope != scope || !at.Before(d.Expires) || d.Expires.After(r.Until) {
			return identity.Denied
		}
		w.Record.Scope = scope
		w.Queue = &d
		deadline = d.Expires
	} else {
		if missingEditValue(x.OTP) {
			return identity.Unavailable
		}
		if x.ChallengeID != scope.ChallengeID {
			return identity.Denied
		}
		if !at.Before(deadline) {
			return identity.Expired
		}
		proof := &editProof{OTPAuthority: x.OTP}
		err = w.Record.Flow.Check(at, scope, proof)
		if ctx.Err() != nil {
			return identity.Unavailable
		}
		if err != nil {
			switch err {
			case identity.Denied:
				if !proof.wrong {
					return identity.Denied
				}
				denied = true
			case identity.Expired, identity.Limited, identity.Stale:
				return err
			default:
				return identity.Unavailable
			}
		} else {
			if w.Record.Flow.Step() != identity.Edit {
				return identity.Denied
			}
			w.Authorize = true
		}
	}
	n, err := e.Rows.SaveEditChallenge(ctx, tx, operation, w)
	if err != nil || n != 1 || ctx.Err() != nil {
		return identity.Unavailable
	}
	commitAt, err := e.Rows.JournalEditChallenge(ctx, tx, operation, w)
	if err != nil || ctx.Err() != nil || commitAt.IsZero() || commitAt.Before(at) {
		return identity.Unavailable
	}
	if !commitAt.Before(x.Until) || !commitAt.Before(r.Until) || !commitAt.Before(g.Until) ||
		!commitAt.Before(deadline) {
		return identity.Expired
	}
	if !x.Registry.Authorize(a, commitAt) {
		return identity.Denied
	}
	if run.commit(ctx, tx) != nil {
		return identity.Unavailable
	}
	if denied {
		return identity.Denied
	}
	return nil
}
