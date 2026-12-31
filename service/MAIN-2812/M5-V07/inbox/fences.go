package inbox

import (
	"context"
	"database/sql"

	"ultratel.local/chat/internal/admin"
	c "ultratel.local/chat/internal/chatcore"
)

// This is a barrier inside D1's transaction, not an RPC. Implementations lock
// the canonical tables in the given order and must never commit tx. A remote
// receiver runs only after commit. No binding => refuse the entire operation.
type Barrier struct {
	Environment, Action, Target, Status           string
	Generation                                    uint64
	AccountEpoch, ResourceVersion, PolicyRevision int64
}

// Each participant must invalidate grants for this target only and verify the
// actual authoritative rows, not a cached result or an async queue marker.
// Unlock permits new grants; it never restores a session, key or media lease.
// A group cannot be dissolved by these methods. Termination must fence the
// retirement ledger; this is not a request to run irreversible erasure.
type Participant interface {
	ApplyBarrier(context.Context, *sql.Tx, Barrier) error
	CheckBarrier(context.Context, *sql.Tx, Barrier) error
}
type Fences struct {
	Environment                                      string
	Sessions, Groups, Calls, Media, Sync, Retirement Participant
}

var _ admin.Fences = Fences{}

// D1 mutates the resource first. Restrict runs BEFORE the policy revision
// bump; Verify runs AFTER it, so both bind to the exact same new revision.
func (f Fences) snapshot(ctx context.Context, tx *sql.Tx, action, target string, gen uint64, epoch int64, after bool) (Barrier, error) {
	var none Barrier
	if tx == nil || ctx.Err() != nil || !token.MatchString(f.Environment) || !token.MatchString(target) {
		return none, c.Denied
	}
	b := Barrier{Environment: f.Environment, Action: action, Target: target, Generation: gen, AccountEpoch: epoch}
	const maximum = 9007199254740991
	if tx.QueryRowContext(ctx, `SELECT revision FROM d1.control WHERE singleton AND environment=$1 FOR UPDATE`, f.Environment).Scan(&b.PolicyRevision) != nil || b.PolicyRevision < 1 || b.PolicyRevision > maximum {
		return none, c.Unavailable
	}
	if !after {
		if b.PolicyRevision == maximum {
			return none, c.Stale
		}
		b.PolicyRevision++
	}
	switch action {
	case "account.lock", "account.unlock", "account.revoke", "account.terminate":
		if gen == 0 || epoch <= 0 {
			return none, c.Denied
		}
		const account = `SELECT version,status FROM d1.accounts WHERE id=$1 AND generation=$2 AND epoch=$3 AND devices=0 FOR UPDATE`
		if tx.QueryRowContext(ctx, account, target, gen, epoch).Scan(&b.ResourceVersion, &b.Status) != nil {
			return none, c.Unavailable
		}
		switch action {
		case "account.lock":
			if b.Status != "locked" {
				return none, c.Stale
			}
		case "account.unlock":
			if b.Status != "active" {
				return none, c.Stale
			}
		case "account.terminate":
			if b.Status != "terminated" {
				return none, c.Stale
			}
		case "account.revoke":
			if b.Status != "active" && b.Status != "locked" {
				return none, c.Stale
			}
		}
	case "group.lock", "group.unlock":
		if gen != 0 || epoch != 0 {
			return none, c.Denied
		}
		const group = `SELECT version,status FROM d1.groups WHERE id=$1 AND members>0 FOR UPDATE`
		if tx.QueryRowContext(ctx, group, target).Scan(&b.ResourceVersion, &b.Status) != nil {
			return none, c.Unavailable
		}
		if action == "group.lock" && b.Status != "locked" || action == "group.unlock" && b.Status != "active" {
			return none, c.Stale
		}
	default:
		return none, c.Denied
	}
	if b.ResourceVersion <= 1 || b.ResourceVersion > maximum || b.PolicyRevision <= 1 {
		return none, c.Stale
	}
	return b, nil
}

// Fixed order shared by both passes. In particular a group operation never
// touches the session registry or the account retirement ledger.
func (f Fences) ordered(b Barrier) ([]Participant, error) {
	first := f.Sessions
	if b.Action == "group.lock" || b.Action == "group.unlock" {
		first = f.Groups
	}
	stages := []Participant{first, f.Calls, f.Media, f.Sync}
	if b.Action == "account.terminate" {
		stages = append(stages, f.Retirement)
	}
	for _, p := range stages {
		if p == nil {
			return nil, c.Unavailable
		}
	}
	return stages, nil
}
func (f Fences) Restrict(ctx context.Context, tx *sql.Tx, action, target string, gen uint64, epoch int64) error {
	b, err := f.snapshot(ctx, tx, action, target, gen, epoch, false)
	if err != nil {
		return err
	}
	stages, err := f.ordered(b)
	if err != nil {
		return err
	}
	for _, p := range stages {
		if ctx.Err() != nil || p.ApplyBarrier(ctx, tx, b) != nil {
			return c.Unavailable
		}
	}
	return ctx.Err()
}
func (f Fences) Verify(ctx context.Context, tx *sql.Tx, action, target string, gen uint64, epoch int64) error {
	b, err := f.snapshot(ctx, tx, action, target, gen, epoch, true)
	if err != nil {
		return err
	}
	stages, err := f.ordered(b)
	if err != nil {
		return err
	}
	for _, p := range stages {
		if ctx.Err() != nil || p.CheckBarrier(ctx, tx, b) != nil {
			return c.Unavailable
		}
	}
	check, err := f.snapshot(ctx, tx, action, target, gen, epoch, true)
	if err != nil || b != check || ctx.Err() != nil {
		return c.Stale
	}
	return nil
}
