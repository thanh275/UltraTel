package alerts

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"unicode/utf8"

	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
	p "ultratel.local/chat/internal/profile"
)

const TargetRowsDDL = `CREATE TABLE IF NOT EXISTS m2.alert_targets (
	ticket_digest bytea PRIMARY KEY CHECK (octet_length(ticket_digest) = 32),
	revision bigint NOT NULL CHECK (revision > 0),
	platform text NOT NULL CHECK (platform <> ''),
	environment text NOT NULL CHECK (environment <> ''),
	handle text NOT NULL DEFAULT ''
);`

// VerifyHandle locally attests current OS permission and the issued opaque
// reference for this exact session, device, platform and environment without network I/O.
type VerifyHandle func(context.Context, *sql.Tx, c.Actor, Target) error

type TargetRows struct {
	Ctx         context.Context
	Tx          *sql.Tx
	Environment string
	Verify      VerifyHandle
}

func (r TargetRows) digest(ticket devices.Ticket) ([]byte, error) {
	if r.Ctx == nil || r.Ctx.Err() != nil || r.Tx == nil || r.Environment == "" {
		return nil, c.Unavailable
	}
	if !ticket.Scope.Valid() || ticket.Session == "" || ticket.Epoch == 0 ||
		!utf8.ValidString(ticket.Scope.Account) || !utf8.ValidString(ticket.Scope.Device) || !utf8.ValidString(ticket.Session) {
		return nil, c.Invalid
	}
	data, err := json.Marshal(ticket)
	if err != nil {
		return nil, c.Invalid
	}
	sum := sha256.Sum256(data)
	return sum[:], nil
}

func (r TargetRows) actorTarget(a c.Actor) ([]byte, string, error) {
	if a.Authorize() != nil {
		return nil, "", c.Denied
	}
	return r.targetKey(a)
}

func (r TargetRows) targetKey(a c.Actor) ([]byte, string, error) {
	platform := string(a.Registry.Machines[a.Ticket.Scope.Device].Info.Platform)
	if platform == "" {
		return nil, "", c.Denied
	}
	key, err := r.digest(a.Ticket)
	return key, platform, err
}

func (r TargetRows) Target(a c.Actor) (Target, error) {
	key, platform, err := r.actorTarget(a)
	if err != nil {
		return Target{}, err
	}
	return r.lockedTarget(a, key, platform)
}

func (r TargetRows) lockedTarget(a c.Actor, key []byte, platform string) (Target, error) {
	var t Target
	var revision int64
	err := r.Tx.QueryRowContext(r.Ctx, `SELECT revision, platform, environment, handle
		FROM m2.alert_targets WHERE ticket_digest = $1 FOR UPDATE`, key).
		Scan(&revision, &t.Platform, &t.Environment, &t.Handle)
	if err == sql.ErrNoRows {
		return Target{}, nil
	}
	if err != nil {
		return Target{}, c.Unavailable
	}
	if revision <= 0 || t.Platform != platform || t.Environment != r.Environment {
		return Target{}, c.Stale
	}
	t.Ticket = a.Ticket
	t.Revision = uint64(revision)
	return t, nil
}

func (r TargetRows) PlanDelivery(a c.Actor, expected Target, directory p.Directory, prefs Prefs, event Event) (Plan, error) {
	// DeliverAlert applies the access gate without requiring an unlocked PIN.
	if !a.Key().Valid() || a.At.IsZero() || !expected.Live(a) {
		return Plan{}, c.Denied
	}
	key, platform, err := r.targetKey(a)
	if err != nil {
		return Plan{}, err
	}
	t, err := r.lockedTarget(a, key, platform)
	if err != nil {
		return Plan{}, err
	}
	if t != expected || !t.Live(a) {
		return Plan{}, c.Stale
	}
	if r.Verify == nil || r.Ctx.Err() != nil {
		return Plan{}, c.Unavailable
	}
	err = r.Verify(r.Ctx, r.Tx, a, t)
	if r.Ctx.Err() != nil {
		return Plan{}, c.Unavailable
	}
	if err != nil {
		switch err {
		case c.Denied, c.Invalid, c.Stale, c.Unavailable:
			return Plan{}, err
		default:
			return Plan{}, c.Unavailable
		}
	}
	plan, err := DeliverAlert(a, t, directory, prefs, event)
	if r.Ctx.Err() != nil {
		return Plan{}, c.Unavailable
	}
	return plan, err
}

func (r TargetRows) WriteTarget(a c.Actor, t Target) error {
	key, platform, err := r.actorTarget(a)
	if err != nil {
		return err
	}
	if t.Ticket != a.Ticket || t.Platform != platform || t.Environment != r.Environment {
		return c.Denied
	}
	if t.Revision == 0 || t.Revision > 1<<63-1 {
		return c.Stale
	}
	if t.Handle != "" {
		if r.Verify == nil {
			return c.Unavailable
		}
		if err := r.Verify(r.Ctx, r.Tx, a, t); err != nil {
			switch err {
			case c.Denied, c.Invalid, c.Stale, c.Unavailable:
				return err
			default:
				return c.Unavailable
			}
		}
	}
	var result sql.Result
	if t.Revision == 1 {
		result, err = r.Tx.ExecContext(r.Ctx, `INSERT INTO m2.alert_targets
			(ticket_digest, revision, platform, environment, handle)
			VALUES ($1, $2, $3, $4, $5) ON CONFLICT DO NOTHING`,
			key, int64(t.Revision), t.Platform, t.Environment, t.Handle)
	} else {
		result, err = r.Tx.ExecContext(r.Ctx, `UPDATE m2.alert_targets
			SET revision = $2, handle = $5
			WHERE ticket_digest = $1 AND platform = $3 AND environment = $4 AND revision = $6`,
			key, int64(t.Revision), t.Platform, t.Environment, t.Handle, int64(t.Revision-1))
	}
	if err != nil {
		return c.Unavailable
	}
	n, err := result.RowsAffected()
	if err != nil {
		return c.Unavailable
	}
	if n != 1 {
		return c.Stale
	}
	return nil
}

// Revoke clears the exact ticket even when its actor can no longer authorize.
func (r TargetRows) Revoke(ticket devices.Ticket) error {
	key, err := r.digest(ticket)
	if err != nil {
		return err
	}
	_, err = r.Tx.ExecContext(r.Ctx, `UPDATE m2.alert_targets
		SET handle = '', revision = revision + 1
		WHERE ticket_digest = $1 AND environment = $2 AND handle <> ''`, key, r.Environment)
	if err != nil {
		return c.Unavailable
	}
	return nil
}
