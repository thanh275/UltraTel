package control

import (
	"context"
	"database/sql"
	"time"

	"ultratel.local/chat/internal/devices"
	"ultratel.local/chat/internal/identity"
)

// EditCommitBinding is the immutable, authenticated changeIdentity intent.
// ProofID identifies a distinct single-use post-OTP authorization.
type EditCommitBinding struct {
	Operation, Action, Target, ProofID string
	Revision                           uint64
	Request                            identity.Request
	Scope                              identity.Binding
	Actor                              devices.Ticket
}

type EditCommitInput struct {
	Binding  EditCommitBinding
	Registry devices.Registry
	Record   EditRecord
	At       time.Time
}

// EditCommitRows is a protected server-side provider. Never issue authority
// from wire claims. LockEditCommit must reject replay, verify the signature
// and policy, authenticate the actor and lock the unique immutable operation,
// owner, registry, session, prior challenge, proof and previously committed
// Edit-stage record with its original unlock-only grant. Supply canonical
// server time and verify the private flow state matches the entire record.
// ConsumeEditAuthorization must conditionally consume exactly one fresh,
// verified post-OTP authorization bound to the exact operation, revision,
// actor, challenge and record. Never reuse the OTP or the initial PIN proof.
// EditEnrollment must reserve fresh credential envelopes bound to that same
// intent, grant, PIN role and epoch and return a transaction-bound authority.
// SaveEditCommit must recheck signature, policy, expiry and live authorization
// at commit, CAS the expected revisions and persist the complete mutation,
// consumed flow, credential rotations, device revocations, atomic outbox and
// unique operation journal together. Return the final CAS affected-row count.
// Use only the supplied transaction. Never expose credentials, perform external
// I/O, retain authority, end the transaction, replay or retry any operation.
type EditCommitRows interface {
	LockEditCommit(context.Context, *sql.Tx, string) (EditCommitInput, error)
	ConsumeEditAuthorization(context.Context, *sql.Tx, EditCommitBinding, EditRecord) (int64, error)
	EditEnrollment(context.Context, *sql.Tx, EditCommitBinding, EditRecord) (identity.EnrollmentAuthority, error)
	SaveEditCommit(context.Context, *sql.Tx, EditCommitBinding, EditRecord, Mutation) (int64, error)
}

type EditCommit struct {
	Rows EditCommitRows
}

func (e EditCommit) Run(ctx context.Context, db *sql.DB, operation string) error {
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

	x, err := e.Rows.LockEditCommit(ctx, tx, operation)
	if err != nil || ctx.Err() != nil {
		return identity.Unavailable
	}
	b, record, at := x.Binding, x.Record, x.At
	r, a, g := b.Request, b.Actor, record.Grant
	o := x.Registry.Owner
	if b.Operation != operation || b.Action != "changeIdentity" || b.ProofID == "" ||
		b.Revision == 0 || b.Revision != o.Revision || o.Revision == ^uint64(0) ||
		o.ID == "" || o.PhoneRef == "" || o.MailRef == "" || o.Generation == 0 || o.PinEpoch == 0 ||
		at.IsZero() || !at.Before(r.Until) || record.Request != r || record.Flow.Step() != identity.Edit ||
		r.FlowID == "" || r.Device == "" || r.Device != a.Scope.Device || a.Session == "" || a.Epoch == 0 ||
		!x.Registry.Authorize(a, at) || !record.Flow.MatchesDevice(r.Device, r.Platform) {
		return identity.Denied
	}
	m, ok := x.Registry.Machines[r.Device]
	if !ok || m.ID != r.Device || m.Info.Platform != r.Platform || m.Session != a.Session || m.Epoch != a.Epoch ||
		g.Owner != o || g.Device != r.Device || g.Session != a.Session || g.Epoch != a.Epoch ||
		g.Purpose != r.Purpose || g.FlowID != r.FlowID || g.Target != b.Target || !g.Until.Equal(r.Until) || !at.Before(g.Until) {
		return identity.Denied
	}
	scope := identity.Binding{FlowID: r.FlowID, Device: r.Device, Purpose: r.Purpose, Channel: identity.Mail,
		DestinationRef: b.Target, ChallengeID: record.Scope.ChallengeID}
	rotate := false
	switch r.Purpose {
	case identity.Phone:
		scope.Channel = identity.SMS
	case identity.Email:
	case identity.OpenPIN, identity.ErasePIN:
		if o.PinEpoch == ^uint64(0) {
			return identity.Stale
		}
		scope.DestinationRef = o.MailRef
		rotate = true
	default:
		return identity.Denied
	}
	if scope.DestinationRef == "" || scope.ChallengeID == "" || b.ProofID == scope.ChallengeID ||
		record.Scope != scope || b.Scope != scope {
		return identity.Denied
	}
	if ctx.Err() != nil {
		return identity.Unavailable
	}
	n, err := e.Rows.ConsumeEditAuthorization(ctx, tx, b, record)
	if err != nil || ctx.Err() != nil {
		return identity.Unavailable
	}
	if n != 1 {
		return identity.Denied
	}
	var enrollment identity.EnrollmentAuthority
	if rotate {
		enrollment, err = e.Rows.EditEnrollment(ctx, tx, b, record)
		if err != nil || missingEditValue(enrollment) || ctx.Err() != nil {
			return identity.Unavailable
		}
	}
	mutation, err := CommitEdit(Snapshot{Registry: x.Registry, Flow: record.Flow}, a, g, at, enrollment)
	if ctx.Err() != nil {
		return identity.Unavailable
	}
	if err != nil {
		switch err {
		case identity.Denied, identity.Expired, identity.Limited, identity.Stale:
			return err
		default:
			return identity.Unavailable
		}
	}
	if mutation.Next.Registry.Owner.Revision != b.Revision+1 || mutation.Next.Flow.Step() != identity.Done {
		return identity.Unavailable
	}
	n, err = e.Rows.SaveEditCommit(ctx, tx, b, record, mutation)
	if err != nil || n != 1 || ctx.Err() != nil {
		return identity.Unavailable
	}
	if run.commit(ctx, tx) != nil {
		return identity.Unavailable
	}
	return nil
}
