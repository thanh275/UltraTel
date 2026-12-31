package identity

import (
	"context"
	"database/sql"
)

// SQLWorkspaceRows receives only independently verified workspace admissions.
// Grant.Revalidate locks current login eligibility and the installation grant.
// The host supplies disposable Budget or Proof after LockWorkspaceMail.
type SQLWorkspaceRows struct{ Challenge SQLChallenge }

var _ WorkspaceMailRows = (*SQLWorkspaceRows)(nil)

func (r *SQLWorkspaceRows) LockWorkspaceMail(ctx context.Context, tx *sql.Tx, key string) (LockedWorkspaceMail, error) {
	var zero LockedWorkspaceMail
	if r == nil {
		return zero, Unavailable
	}
	s := &r.Challenge
	b := s.Expected
	if b.Purpose != Login || b.Channel != Mail || b.DestinationRef != s.Owner.MailRef {
		return zero, Denied
	}
	switch s.Request.Platform {
	case "PA", "TA", "MC", "WN", "WB":
	default:
		return zero, Denied
	}
	t, err := s.lock(ctx, tx, key)
	if err != nil {
		return zero, err
	}
	f := t.old
	if t.binding != b || t.version == 0 || !f.valid(t.at) || f.step != Mail || f.mailOK ||
		f.dest != f.owner.MailRef || !f.owner.valid() || !f.MatchesDevice(t.grant.Device, f.req.Platform) ||
		f.req.PhoneRef != f.owner.PhoneRef {
		return zero, Denied
	}
	s.turn.Store(t)
	return LockedWorkspaceMail{
		Operation: key, Action: t.grant.Action, Request: f.req, Owner: f.owner, Device: f.req.Device,
		Platform: f.req.Platform, InstallationVerified: true, AuthenticatedGrant: true, Eligible: true,
		At: t.at, Current: &f, ChallengeID: b.ChallengeID, Limits: t.limits,
	}, nil
}

func (r *SQLWorkspaceRows) SaveWorkspaceMail(ctx context.Context, tx *sql.Tx, key string, next Flow, d *Dispatch) (int64, error) {
	if r == nil {
		return 0, Unavailable
	}
	t := r.Challenge.turn.Swap(nil)
	if t == nil || t.binding != r.Challenge.Expected || t.binding.Purpose != Login ||
		t.binding.Channel != Mail || next.step != Mail && next.step != PIN {
		return 0, Denied
	}
	if next.step == PIN && (d != nil || !next.CanEnterPIN(t.at, t.old.owner, t.grant.Device)) {
		return 0, Denied
	}
	return t.save(ctx, tx, key, next, d)
}
