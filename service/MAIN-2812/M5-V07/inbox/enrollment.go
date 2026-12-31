// Internal A1/D1 registration unit. No endpoint, public credentials or default
// operator privileges. All methods run on the same restricted primary.
package inbox

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"time"
	"ultratel.local/chat/internal/admin"
	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/control"
	"ultratel.local/chat/internal/identity"
	"ultratel.local/chat/internal/quota"
)

// The enrolled A1 store resolves an authenticated operation, never a request
// payload. Claim must lock the subject, flow and idempotency record, verify the
// exact input binding, and reject conflicting reuse. Already committed means
// no second mutation; no ticket is returned even on a replay.
type RegistrationStore interface {
	Claim(context.Context, *sql.Tx, string, string, string) (control.Snapshot, control.Enroll, bool, error)
	// Save flow, unique profile, protected A1 state, old-ID retirement, D1 account
	// metadata and the bound operation receipt as applicable. For a pending plan
	// save only flow and pending receipt, never a device or a new active subject.
	// Do not commit, deliver, or call external services. Supplies the canonical
	// official room and session deadline only for the first active device.
	StageRegistration(context.Context, *sql.Tx, string, string, string, control.RegistrationPlan) (string, time.Time, error)
}

type EnrollmentWriter struct {
	Primary     *sql.DB
	Environment string
	Trust       admin.Trust
	Authority   identity.EnrollmentAuthority
	Store       RegistrationStore
}

// Persist once, or fail without an acknowledgement. A commit error is
// ambiguous: reconcile by authenticated operation ID. Delivery is separate.
func (w EnrollmentWriter) CommitRegistration(ctx context.Context, flow, op string) error {
	if ctx.Err() != nil || w.Primary == nil || w.Trust == nil || w.Store == nil || w.Authority == nil || !token.MatchString(w.Environment) || !token.MatchString(flow) || !token.MatchString(op) {
		return c.Denied
	}
	tx, err := w.Primary.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return c.Unavailable
	}
	defer tx.Rollback()
	var revision int64
	if tx.QueryRowContext(ctx, `SELECT revision FROM d1.control WHERE singleton AND environment=$1 FOR UPDATE`, w.Environment).Scan(&revision) != nil || revision < 1 || revision > 9007199254740991 {
		return c.Unavailable
	}
	snap, in, committed, err := w.Store.Claim(ctx, tx, w.Environment, flow, op)
	if err != nil || ctx.Err() != nil {
		return c.Denied
	}
	if committed {
		return nil
	} // rollback the read-only claim; never replay admission
	if in.Operation != op || !token.MatchString(in.Device) || !token.MatchString(in.Profile.NewID) || !snap.Flow.MatchesRegistration(flow) {
		return c.Denied
	}
	svc := admin.Service{DB: w.Primary, Environment: w.Environment, Trust: w.Trust}
	plan, err := svc.Register(ctx, tx, flow, snap, in, w.Authority)
	if err != nil {
		return err
	}
	staged := plan
	if !plan.Pending {
		staged.Registry = plan.Registry.Copy()
	}
	room, until, err := w.Store.StageRegistration(ctx, tx, w.Environment, flow, op, staged)
	if err != nil || ctx.Err() != nil {
		return c.Unavailable
	}
	if plan.Pending {
		if room != "" || !until.IsZero() || plan.First.Session != "" || !plan.Flow.MatchesRegistration(flow) {
			return c.Stale
		}
	} else {
		if plan.Intent.FlowID != flow || plan.First.Scope.Device != in.Device || plan.First.Session != in.Session || plan.Intent.New.ID != in.Profile.NewID {
			return c.Stale
		}
		if err := w.projectFirst(ctx, tx, plan, room, until); err != nil {
			return err
		}
	}
	if ctx.Err() != nil || tx.Commit() != nil {
		return c.Unavailable
	}
	return nil
}

// Brand new identity only. No UPSERT, reactivation, copying of seats, attempts,
// sessions or rights. Old IDs must have a durable fence in the same primary.
func (w EnrollmentWriter) projectFirst(ctx context.Context, tx *sql.Tx, p control.RegistrationPlan, room string, until time.Time) error {
	o, t := p.Intent.New, p.First
	k := c.Key{ID: o.ID, Generation: o.Generation}
	store := sessionStore{w.Environment, t}
	if tx == nil || ctx.Err() != nil || p.Pending || p.Registry.Owner != o || !store.subject(w.Environment, k) || !token.MatchString(room) || !until.After(time.Now().UTC()) || len(p.Registry.Machines) != 1 || !p.Registry.Authorize(t, time.Now().UTC()) || o.Revision != 1 || o.PinEpoch != 1 || o.Generation != 1 || t.Epoch != 1 {
		return c.Denied
	}
	if p.Intent.RevokeOld {
		var fenced bool
		if p.Intent.Supersedes == o.ID || p.Intent.Supersedes != p.Expected.ID || p.Expected.Generation == 0 || tx.QueryRowContext(ctx, `SELECT a.status='terminated' AND a.devices=0 FROM d1.accounts a JOIN authority.retired r ON r.account_id=a.id AND r.generation=a.generation WHERE r.environment=$1 AND a.id=$2 AND a.generation=$3 FOR SHARE OF a`, w.Environment, p.Expected.ID, p.Expected.Generation).Scan(&fenced) != nil || !fenced {
			return c.Stale
		}
	} else if p.Expected.ID != "" || p.Intent.Supersedes != "" {
		return c.Stale
	}
	var epoch int64
	const fresh = `SELECT epoch FROM d1.accounts a WHERE a.id=$1 AND a.generation=$2 AND version=1 AND status='active' AND devices=1 AND label=$3 AND username=$4 AND phone_index<>'' AND NOT EXISTS (SELECT FROM authority.retired WHERE environment=$5 AND account_id=a.id) FOR SHARE OF a`
	if tx.QueryRowContext(ctx, fresh, o.ID, o.Generation, p.Intent.Profile.DisplayName, p.Intent.Profile.Username, w.Environment).Scan(&epoch) != nil || epoch != 1 {
		return c.Stale
	}
	d := p.Registry.Machines[t.Scope.Device]
	if !d.Info.Platform.Mobile() || d.Revision != 1 || d.Attempts.Failures != 0 || !d.Attempts.Until.IsZero() {
		return c.Stale
	}
	digest := sha256.Sum256([]byte(t.Session))
	const principal = `INSERT INTO authority.principal(environment,account_id,generation,pin_epoch,revision) VALUES($1,$2,$3,$4,$5)`
	const machine = `INSERT INTO authority.device(environment,account_id,generation,device_id,session_digest,platform,device_epoch,pin_epoch,issued_epoch,revision,remote_locked,revoked,unlocked,failures,blocked_until,valid_until) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,false,false,true,0,NULL,$11)`
	const official = `INSERT INTO authority.official(environment,account_id,generation,room_id,revision,active,history_floor,cleared,cutover) VALUES($1,$2,$3,$4,1,true,0,0,0)`
	if _, err := tx.ExecContext(ctx, principal, w.Environment, o.ID, o.Generation, o.PinEpoch, o.Revision); err != nil {
		return c.Unavailable
	}
	if _, err := tx.ExecContext(ctx, machine, w.Environment, o.ID, o.Generation, d.ID, digest[:], string(d.Info.Platform), d.Epoch, o.PinEpoch, epoch, d.Revision, until.UTC()); err != nil {
		return c.Unavailable
	}
	if _, err := tx.ExecContext(ctx, official, w.Environment, o.ID, o.Generation, room); err != nil {
		return c.Unavailable
	}
	reg, issued, err := store.LockSession(ctx, tx, w.Environment, k, d.ID)
	if err != nil || issued != epoch || reg.Owner.Revision != o.Revision || reg.Machines[d.ID].Revision != d.Revision || reg.Machines[d.ID].Info.Platform != d.Info.Platform {
		return c.Stale
	}
	seat, err := store.LockSeat(ctx, tx, w.Environment, k)
	if err != nil || seat.ID != room || seat.Version != 1 || seat.Members[k] != (c.Seat{Active: true}) || ctx.Err() != nil {
		return c.Stale
	}
	return (quota.Ledger{Ctx: ctx, Tx: tx, Environment: w.Environment}).Create(k)
}
