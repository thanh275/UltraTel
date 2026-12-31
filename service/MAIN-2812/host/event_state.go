package host

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"math"
	"strings"
	"time"

	"ultratel.local/chat/internal/devices"
)

type eventState struct {
	Policy, Account, Principal, Device, Through int64
}

// readEventState requires a ticket from an independently verified proof.
func readEventState(ctx context.Context, db *sql.DB, environment, subscription string, t devices.Ticket) (eventState, error) {
	s := t.Scope
	if ownerNil(ctx) || ctx.Err() != nil || db == nil || !originEnvironment.MatchString(environment) ||
		!s.Valid() || strings.TrimSpace(s.Account) == "" || strings.TrimSpace(s.Device) == "" ||
		s.Generation > math.MaxInt64 || s.PinEpoch > math.MaxInt64 ||
		t.Epoch == 0 || t.Epoch > math.MaxInt64 || strings.TrimSpace(t.Session) == "" {
		return eventState{}, errChatUnavailable
	}

	const control = `SELECT c.revision, a.version, p.revision, d.revision, 0::bigint
 FROM d1.control c
 JOIN d1.accounts a ON a.id=$2 AND a.generation=$3 AND a.status='active' AND a.epoch>0
 JOIN authority.principal p ON p.environment=c.environment AND p.account_id=a.id
 AND p.generation=a.generation AND p.pin_epoch=$5
 JOIN authority.device d ON d.environment=p.environment AND d.account_id=p.account_id
 AND d.generation=p.generation AND d.device_id=$4 AND d.pin_epoch=p.pin_epoch
 AND d.device_epoch=$6 AND d.issued_epoch=a.epoch AND d.session_digest=$7
 WHERE c.singleton AND c.environment=$1 AND NOT d.revoked AND d.valid_until>clock_timestamp()
 AND NOT EXISTS (SELECT FROM authority.retired r WHERE r.environment=p.environment
 AND r.account_id=p.account_id AND r.generation=p.generation)`
	const syncState = `SELECT c.revision, a.version, p.revision, d.revision, COALESCE(m.through, 0)
 FROM d1.control c
 JOIN d1.accounts a ON a.id=$2 AND a.generation=$3 AND a.status='active' AND a.epoch>0
 JOIN authority.principal p ON p.environment=c.environment AND p.account_id=a.id
 AND p.generation=a.generation AND p.pin_epoch=$5
 JOIN authority.device d ON d.environment=p.environment AND d.account_id=p.account_id
 AND d.generation=p.generation AND d.device_id=$4 AND d.pin_epoch=p.pin_epoch
 AND d.device_epoch=$6 AND d.issued_epoch=a.epoch AND d.session_digest=$7
 LEFT JOIN m2.streams m ON m.owner_id=a.id AND m.generation=a.generation
 WHERE c.singleton AND c.environment=$1 AND NOT d.revoked AND d.valid_until>clock_timestamp()
 AND d.unlocked AND NOT d.remote_locked AND (d.blocked_until IS NULL OR d.blocked_until<=clock_timestamp())
 AND NOT EXISTS (SELECT FROM authority.retired r WHERE r.environment=p.environment
 AND r.account_id=p.account_id AND r.generation=p.generation)`

	var query string
	switch subscription {
	case "control":
		query = control
	case "sync":
		query = syncState
	default:
		return eventState{}, errChatUnavailable
	}

	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	digest := sha256.Sum256([]byte(t.Session))
	var state eventState
	err := db.QueryRowContext(ctx, query, environment, s.Account, int64(s.Generation), s.Device,
		int64(s.PinEpoch), int64(t.Epoch), digest[:]).Scan(
		&state.Policy, &state.Account, &state.Principal, &state.Device, &state.Through)
	if err != nil || ctx.Err() != nil || state.Policy <= 0 || state.Account <= 0 ||
		state.Principal <= 0 || state.Device <= 0 || state.Through < 0 {
		return eventState{}, errChatUnavailable
	}
	return state, nil
}
