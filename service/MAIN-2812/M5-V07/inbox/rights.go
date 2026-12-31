package inbox

import (
	"context"
	"database/sql"
	c "ultratel.local/chat/internal/chatcore"
)

// Bind only in a deployment where every issuer and consumer uses these
// canonical tables. Never infer external disconnection from a database change.
type sqlParticipant struct{ env, domain string }

var _ Participant = sqlParticipant{}

func DatabaseFences(environment string) (Fences, error) {
	if !token.MatchString(environment) {
		return Fences{}, c.Denied
	}
	return Fences{Environment: environment, Sessions: sqlParticipant{environment, "sessions"}, Groups: sqlParticipant{environment, "group"}, Calls: sqlParticipant{environment, "calls"}, Media: sqlParticipant{environment, "media"}, Sync: sqlParticipant{environment, "sync"}, Retirement: sqlParticipant{environment, "retirement"}}, nil
}

// Recheck the D1 row, singleton and exact revision in each pass. Reject
// calls made outside the pre-bump/apply or post-bump/check stage.
func (p sqlParticipant) guard(ctx context.Context, tx *sql.Tx, b Barrier, after bool) error {
	if p.env != b.Environment || ctx.Err() != nil || tx == nil {
		return c.Denied
	}
	f := Fences{Environment: p.env}
	actual, err := f.snapshot(ctx, tx, b.Action, b.Target, b.Generation, b.AccountEpoch, after)
	if err != nil || actual != b {
		return c.Stale
	}
	switch p.domain {
	case "sessions":
		if b.Generation == 0 {
			return c.Denied
		}
	case "group":
		if b.Generation != 0 {
			return c.Denied
		}
	case "retirement":
		if b.Action != "account.terminate" {
			return c.Denied
		}
	case "calls", "media", "sync":
	default:
		return c.Denied
	}
	return nil
}

// Only fixed SQL fragments. A session cut includes room-admission leases of
// the same subject, even where other members may stay active in that group.
func (p sqlParticipant) scope(b Barrier) (string, []any) {
	if b.Generation == 0 {
		return `environment=$1 AND domain=$2 AND group_id=$3`, []any{p.env, p.domain, b.Target}
	}
	domain := p.domain
	if domain == "sessions" {
		domain = "group"
	}
	return `environment=$1 AND domain=$2 AND account_id=$3 AND generation=$4`, []any{p.env, domain, b.Target, b.Generation}
}
func (p sqlParticipant) ApplyBarrier(ctx context.Context, tx *sql.Tx, b Barrier) error {
	if err := p.guard(ctx, tx, b, false); err != nil {
		return err
	}
	if p.domain == "retirement" {
		const add = `INSERT INTO authority.retired(environment,account_id,generation,policy_revision,account_epoch) VALUES($1,$2,$3,$4,$5)`
		if _, err := tx.ExecContext(ctx, add, p.env, b.Target, b.Generation, b.PolicyRevision, b.AccountEpoch); err != nil {
			return c.Unavailable
		}
		if _, err := tx.ExecContext(ctx, `UPDATE authority.official SET active=false,revision=revision+1 WHERE environment=$1 AND account_id=$2 AND generation=$3 AND active`, p.env, b.Target, b.Generation); err != nil {
			return c.Unavailable
		}
		return ctx.Err()
	}
	if p.domain == "sessions" {
		var rev int64
		if tx.QueryRowContext(ctx, `SELECT revision FROM authority.principal WHERE environment=$1 AND account_id=$2 AND generation=$3 FOR UPDATE`, p.env, b.Target, b.Generation).Scan(&rev) != nil || rev <= 0 {
			return c.Unavailable
		}
		// Preserve remote lock state and all failed attempts. Unlock is NOT admit.
		const cut = `UPDATE authority.device SET revoked=true,unlocked=false,session_digest=NULL,device_epoch=device_epoch+1,revision=revision+1
  WHERE environment=$1 AND account_id=$2 AND generation=$3 AND NOT revoked AND session_digest IS NOT NULL`
		if _, err := tx.ExecContext(ctx, cut, p.env, b.Target, b.Generation); err != nil {
			return c.Unavailable
		}
	}
	where, args := p.scope(b)
	mark := "$4"
	if b.Generation != 0 {
		mark = "$5"
	}
	q := `UPDATE authority.lease SET revoked_at=` + mark + ` WHERE ` + where + ` AND revoked_at IS NULL`
	if _, err := tx.ExecContext(ctx, q, append(args, b.PolicyRevision)...); err != nil {
		return c.Unavailable
	}
	return ctx.Err()
}
func (p sqlParticipant) CheckBarrier(ctx context.Context, tx *sql.Tx, b Barrier) error {
	if err := p.guard(ctx, tx, b, true); err != nil {
		return err
	}
	var ok bool
	if p.domain == "retirement" {
		const q = `SELECT EXISTS(SELECT FROM authority.retired WHERE environment=$1 AND account_id=$2 AND generation=$3 AND policy_revision=$4 AND account_epoch=$5)
  AND NOT EXISTS(SELECT FROM authority.official WHERE environment=$1 AND account_id=$2 AND generation=$3 AND active)`
		if tx.QueryRowContext(ctx, q, p.env, b.Target, b.Generation, b.PolicyRevision, b.AccountEpoch).Scan(&ok) != nil || !ok {
			return c.Stale
		}
		return ctx.Err()
	}
	if p.domain == "sessions" {
		const q = `SELECT EXISTS(SELECT FROM authority.principal WHERE environment=$1 AND account_id=$2 AND generation=$3)
  AND NOT EXISTS(SELECT FROM authority.device WHERE environment=$1 AND account_id=$2 AND generation=$3 AND (unlocked OR session_digest IS NOT NULL))`
		if tx.QueryRowContext(ctx, q, p.env, b.Target, b.Generation).Scan(&ok) != nil || !ok {
			return c.Stale
		}
	}
	where, args := p.scope(b)
	q := `SELECT NOT EXISTS(SELECT FROM authority.lease WHERE ` + where + ` AND revoked_at IS NULL)`
	if tx.QueryRowContext(ctx, q, args...).Scan(&ok) != nil || !ok || ctx.Err() != nil {
		return c.Stale
	}
	return nil
}
