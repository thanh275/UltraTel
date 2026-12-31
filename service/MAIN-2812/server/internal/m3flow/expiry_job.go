package m3flow

import (
	"context"
	"database/sql"
	"reflect"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	c "ultratel.local/chat/internal/chatcore"
	m "ultratel.local/chat/internal/messages"
	r "ultratel.local/chat/internal/retention"
)

// ExpiryJob is a trusted independent worker. Both callbacks must use only the
// supplied transaction and must never commit, roll back or perform external IO.
type ExpiryJob struct {
	DB *sql.DB
	// Environment is required and comes from trusted worker configuration.
	Environment string
	// Claim must lock one authorized due work row by opaque job ID in
	// Environment and consume it via CAS in this transaction. The host must
	// maintain A3 authorization for the claimed scope through commit.
	Claim func(context.Context, *sql.Tx, string) (room, id string, version uint64, err error)
	// Apply must atomically recheck A3 authorization for the claimed scope in
	// Environment. On deletion, SQL cleanup owns m2.object_refs, m2.object_grants
	// and m2.object_leases. Apply owns other grant state, projections, indexes,
	// notifications, outbox writes and invalidations in the same transaction.
	// It must update the backup marker and finalize the claimed job. It must
	// never write logical charges or delete objects or independent copies.
	Apply func(context.Context, *sql.Tx, r.Clean) error
}

func validExpiryID(id string) bool {
	return id != "" && utf8.ValidString(id) && strings.TrimSpace(id) == id &&
		strings.IndexFunc(id, unicode.IsControl) < 0
}

func (job ExpiryJob) Run(ctx context.Context, jobID string) error {
	if nilObjectDependency(ctx) || ctx.Err() != nil || job.DB == nil || job.Claim == nil || job.Apply == nil {
		return c.Unavailable
	}
	if job.Environment == "" || strings.TrimSpace(job.Environment) != job.Environment || !validExpiryID(jobID) {
		return c.Invalid
	}
	tx, err := job.DB.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return c.Unavailable
	}
	defer tx.Rollback()
	if ctx.Err() != nil {
		return c.Unavailable
	}
	room, id, version, err := job.Claim(ctx, tx, jobID)
	if ctx.Err() != nil {
		return c.Unavailable
	}
	if err != nil {
		return searchWindowError(err)
	}
	if !validExpiryID(room) || !validExpiryID(id) || version == 0 {
		return c.Invalid
	}
	rows := m.MessageRows{Ctx: ctx, Tx: tx}
	current, err := rows.Load(room, id)
	if err != nil {
		return searchWindowError(err)
	}
	if current.Room != room || current.ID != id || current.Version != version {
		return c.Stale
	}
	var now time.Time
	if ctx.Err() != nil || tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now) != nil || now.IsZero() {
		return c.Unavailable
	}
	if ctx.Err() != nil {
		return c.Unavailable
	}
	next, clean, err := r.Sweep(now, current, version)
	if err != nil {
		return searchWindowError(err)
	}
	want := m.Message{Room: room, ID: id, Seq: current.Seq, Version: version + 1, Expired: true}
	marker := r.Tombstone{Room: room, ID: id, Reason: "expired", Scope: "all", Through: current.Seq, Revision: version + 1}
	if !reflect.DeepEqual(next, want) || clean.Marker != marker || clean.Reference != current.Media.Grant || len(clean.Invalidate) == 0 {
		return c.Invalid
	}
	if err := rows.Store(version, next); err != nil {
		return searchWindowError(err)
	}
	if ctx.Err() != nil {
		return c.Unavailable
	}
	err = job.Apply(ctx, tx, clean)
	if ctx.Err() != nil {
		return c.Unavailable
	}
	if err != nil {
		return searchWindowError(err)
	}
	err = releaseCharges(ctx, tx, job.Environment, nil, clean)
	if ctx.Err() != nil {
		return c.Unavailable
	}
	if err != nil {
		return searchWindowError(err)
	}
	if ctx.Err() != nil || tx.Commit() != nil {
		return c.Unavailable
	}
	return nil
}
