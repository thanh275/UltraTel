package control

import (
	"context"
	"ultratel.local/chat/internal/identity"
)

// WithCommittedDelivery joins a supervisor's per-recipient claim to the
// immutable event expected by DeliverPINNotice. The turn authenticates
// both sealed records, the ordinal and the exact still-live session.
// Broker must also persist a separate non-replayable transport reservation.
func (s SQLPINNotices) WithCommittedDelivery(ctx context.Context, delivery, event string, send func(PINNoticeDelivery) error) error {
	if missingPINValue(ctx) || ctx.Err() != nil || s.DB == nil || s.Open == nil || s.Broker == nil ||
		s.Vault.Environment != "staging" || !pinEventID.MatchString(delivery) || !pinEventID.MatchString(event) || send == nil {
		return identity.Denied
	}
	return (pinNoticeTurn{s, delivery, event}).WithPINNotice(ctx, event, send)
}
