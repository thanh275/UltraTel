package host

import (
	"context"
	"crypto/tls"
	"database/sql"
	"time"

	"ultratel.local/chat/internal/m3flow"
	"ultratel.local/chat/internal/retention"
	r "ultratel.local/chat/m5runtime"
)

// ExpiryDeployment owns a dedicated database role for this exact deployment.
// Both Current checks must be trusted, local and nonblocking. The supervisor
// must cancel the lifetime synchronously on revocation.
type ExpiryDeployment struct {
	Environment, JobID string
	Until              time.Time
	Database           Postgres
	Catalog            *r.CatalogTrust
	// Claim must lock and consume the authorized due job by CAS and hold
	// server-side A3 authority for its exact scope through commit.
	Claim func(context.Context, *sql.Tx, string) (room, id string, version uint64, err error)
	// Apply must atomically recheck A3 at effect and persist only canonical
	// expiry state. Both callbacks use only the supplied transaction, with
	// no external IO, transaction completion or additional deletion.
	Apply   func(context.Context, *sql.Tx, retention.Clean) error
	Current func(context.Context, string, string) bool
}

func (d ExpiryDeployment) run(ctx context.Context, env string, live func() bool) (result error) {
	defer func() {
		if recover() != nil {
			result = errLaunch
		}
	}()
	if !chatContextLive(ctx) || live == nil || !originEnvironment.MatchString(env) ||
		d.Environment != env || d.Database.Environment != env || d.Database.Role == "" ||
		!otpBudgetID.MatchString(d.JobID) || d.Catalog == nil || !d.Catalog.WorkerValid(env) ||
		d.Current == nil || d.Database.Current == nil || d.Database.Client == nil ||
		d.Claim == nil || d.Apply == nil || !time.Now().Before(d.Until) {
		return errLaunch
	}
	lifetime, cancel := context.WithDeadline(ctx, d.Until)
	defer cancel()
	valid := func(call context.Context) bool {
		return chatContextLive(ctx) && chatContextLive(lifetime) && chatContextLive(call) &&
			time.Now().Before(d.Until) && d.Catalog.WorkerValid(env)
	}
	authorized := func(call context.Context) bool {
		if !valid(call) || !live() || !valid(call) || !d.Current(call, env, d.JobID) ||
			!valid(call) || !live() || !valid(call) || !d.Database.Current(call, env, d.Database.Role) ||
			!valid(call) || !live() || !valid(call) {
			cancel()
			return false
		}
		return true
	}
	in := d.Database
	in.Current = func(call context.Context, environment, role string) bool {
		return environment == env && role == d.Database.Role && authorized(call)
	}
	in.Client = func(call context.Context) (tls.Certificate, error) {
		if !authorized(call) {
			return tls.Certificate{}, errLaunch
		}
		cert, err := d.Database.Client(call)
		if !authorized(call) || err != nil {
			return tls.Certificate{}, errLaunch
		}
		return cert, nil
	}
	if !authorized(lifetime) {
		return errLaunch
	}
	db, err := OpenPostgres(lifetime, in)
	if db != nil {
		defer func() {
			if db.Close() != nil || !authorized(lifetime) {
				result = errLaunch
			}
		}()
	}
	if !authorized(lifetime) || err != nil || db == nil {
		return errLaunch
	}
	var claimed *sql.Tx
	var room, id string
	var version uint64
	var attempted, applied bool
	job := m3flow.ExpiryJob{
		DB:          db,
		Environment: env,
		Claim: func(call context.Context, tx *sql.Tx, jobID string) (string, string, uint64, error) {
			if attempted || tx == nil || jobID != d.JobID || !authorized(call) {
				return "", "", 0, errLaunch
			}
			attempted = true
			claimedRoom, claimedID, claimedVersion, err := d.Claim(call, tx, jobID)
			if !authorized(call) || err != nil || claimedRoom == "" || claimedID == "" ||
				claimedVersion == 0 || claimedVersion >= 1<<53-1 {
				return "", "", 0, errLaunch
			}
			claimed, room, id, version = tx, claimedRoom, claimedID, claimedVersion
			return room, id, version, nil
		},
		Apply: func(call context.Context, tx *sql.Tx, clean retention.Clean) error {
			if applied || tx == nil || tx != claimed || !authorized(call) {
				return errLaunch
			}
			applied = true
			want := retention.Tombstone{Room: room, ID: id, Reason: "expired", Scope: "all", Through: clean.Marker.Through, Revision: version + 1}
			if clean.Marker != want || clean.Marker.Through == 0 || len(clean.Invalidate) == 0 {
				return errLaunch
			}
			clean.Invalidate = append([]string(nil), clean.Invalidate...)
			if !authorized(call) {
				return errLaunch
			}
			err := d.Apply(call, tx, clean)
			if !authorized(call) || err != nil {
				return errLaunch
			}
			return nil
		},
	}
	if !authorized(lifetime) {
		return errLaunch
	}
	err = job.Run(lifetime, d.JobID)
	if !authorized(lifetime) || err != nil || !applied {
		return errLaunch
	}
	return nil
}
