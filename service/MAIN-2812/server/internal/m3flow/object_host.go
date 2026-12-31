package m3flow

import (
	"context"
	"database/sql"
	"time"

	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
	"ultratel.local/chat/internal/quota"
	s "ultratel.local/chat/internal/storage"
)

var _ ObjectHost = (*SQLObjects)(nil)
var _ LibraryHost = (*SQLObjects)(nil)

// CheckUploadTarget preauthorizes the private issuer before it asks
// the layout broker. StageUpload repeats the checks with the actual plan.
func (v *SQLObjects) CheckUploadTarget(ctx context.Context, t devices.Ticket, key string, r TransferRequest) error {
	if _, err := r.Command(t, key); err != nil || r.Op != "beginObject" {
		return c.Invalid
	}
	return v.within(ctx, t, func(tx *sql.Tx, a c.Actor) (time.Time, error) {
		st, err := v.balance(ctx, tx, a, r.Reservation)
		if err != nil {
			return time.Time{}, err
		}
		h := st.Hold
		if h.Kind != r.Kind || h.Object != r.Object || h.Bytes != r.Bytes {
			return time.Time{}, c.Denied
		}
		st.Object = s.Object{Kind: h.Kind}
		return h.Until, v.destination(ctx, tx, a, &st, r.Room)
	})
}

func (v *SQLObjects) Usage(ctx context.Context, tx *sql.Tx, a c.Actor) (quota.Book, quota.Policy, error) {
	fail := func(err error) (quota.Book, quota.Policy, error) { return quota.Book{}, quota.Policy{}, err }
	current, err := v.check(ctx, tx, a)
	if err != nil {
		return fail(err)
	}
	p, err := v.rooms.limits(ctx, tx, current.Key())
	if err != nil {
		return fail(err)
	}
	b, err := (quota.Ledger{Ctx: ctx, Tx: tx, Environment: v.rooms.Environment}).Lock(current)
	if err != nil {
		return fail(err)
	}
	fresh, err := v.check(ctx, tx, current)
	if err != nil {
		return fail(err)
	}
	if _, err = b.Usage(fresh, p); err != nil {
		return fail(err)
	}
	return b, p, nil
}
