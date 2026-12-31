package m3flow

import (
	"context"
	"database/sql"
	"reflect"

	"ultratel.local/chat/internal/alerts"
	c "ultratel.local/chat/internal/chatcore"
	flow "ultratel.local/chat/internal/chatflow"
	"ultratel.local/chat/internal/contacts"
	"ultratel.local/chat/internal/messages"
	p "ultratel.local/chat/internal/profile"
	"ultratel.local/chat/internal/quota"
	r "ultratel.local/chat/internal/retention"
	sy "ultratel.local/chat/internal/sync"
)

// DomainHost is trusted and bound solely to the supplied transaction. It owns
// canonical Room state, grant and revocation locks, cleanup and allocation.
type DomainHost interface {
	quota.ReservationUnit
	contacts.DirectoryHost
	contacts.BookHost
	MessageHost
	SendHost
	Boundary(c.Actor, flow.Request) (Boundary, error)
	ResolveRetention(c.Actor, string) (p.Directory, c.Room, r.Policy, uint64, r.Period, string, error)
	StoreRetention(next r.Policy, expected uint64) error
	Preferences(c.Actor) (alerts.Prefs, map[string]bool, error)
	WritePreferences(c.Actor, alerts.Prefs) error
}

// OpenDomain must acquire a transaction-bound host without writes, including
// when the transaction is used for a read or replay.
type OpenDomain func(context.Context, *sql.Tx) (DomainHost, error)

type domainUnit struct {
	DomainHost
	*MessageUnit
	*SendUnit
	*contacts.BookUnit
	RefRows
	alerts.TargetRows
	sy.DraftRows
}

var _ M2Unit = (*domainUnit)(nil)

// commandRow.Previous has already locked the immutable receipt. Check its
// live message too, including on the read-only ReconcileSend path. Never
// allocate or write during reconciliation.
func verifySendReplay(ctx context.Context, tx *sql.Tx, a c.Actor, receipt c.Receipt, open OpenDomain, load LockSession) error {
	cmd := receipt.Command
	if nilObjectDependency(ctx) || ctx.Err() != nil || tx == nil || open == nil || load == nil {
		return c.Unavailable
	}
	if !validSession(a) || cmd.Actor != a.Key() || cmd.Kind != "sendMessage" || cmd.Resource == "" ||
		receipt.Subject == "" || receipt.Seq == 0 || receipt.Revision == 0 {
		return c.Denied
	}
	host, err := open(ctx, tx)
	if err != nil || nilObjectDependency(host) || ctx.Err() != nil {
		return c.Unavailable
	}
	room, err := host.Room(a, cmd.Resource)
	if err != nil || room.ID != cmd.Resource || room.Check(a) != nil || room.Kind == c.Official {
		return c.Denied
	}
	directory, preview, err := host.MessageDirectory(a, room)
	if err != nil || preview || !directory.Live(a.Key()) || ctx.Err() != nil {
		return c.Denied
	}
	item, err := (messages.MessageRows{Ctx: ctx, Tx: tx}).Load(room.ID, receipt.Subject)
	if err != nil || item.ID != receipt.Subject || item.Room != room.ID || item.Seq != receipt.Seq ||
		item.Author != a.Key() || item.Version < receipt.Revision || !item.Live(a, room) {
		return c.Denied
	}
	current, err := load(ctx, tx, a.Ticket)
	if err != nil || ctx.Err() != nil || current.Ticket != a.Ticket || current.Key() != a.Key() ||
		current.At.Before(a.At) || !validSession(current) || !item.Live(current, room) {
		return c.Denied
	}
	return nil
}

func NewDomainAPI(db *sql.DB, environment, origin string, consume ConsumeSession, load LockSession, allow CheckReplay, open OpenDomain, verify alerts.VerifyHandle) (M2API, error) {
	if open == nil || verify == nil || allow == nil || load == nil {
		return M2API{}, c.Unavailable
	}
	replay := func(ctx context.Context, tx *sql.Tx, a c.Actor, receipt c.Receipt) error {
		if err := allow(ctx, tx, a, receipt); err != nil {
			return err
		}
		if ctx.Err() != nil {
			return c.Unavailable
		}
		if receipt.Command.Kind == "sendMessage" {
			return verifySendReplay(ctx, tx, a, receipt, open, load)
		}
		return nil
	}
	return NewSessionAPI(db, environment, origin, consume, load, replay, func(ctx context.Context, tx *sql.Tx) (M2Unit, error) {
		if ctx == nil || ctx.Err() != nil || tx == nil {
			return nil, c.Unavailable
		}
		host, err := open(ctx, tx)
		if ctx.Err() != nil {
			return nil, c.Unavailable
		}
		if err != nil {
			return nil, messageHostError(err)
		}
		if host == nil {
			return nil, c.Unavailable
		}
		v := reflect.ValueOf(host)
		switch v.Kind() {
		case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Ptr, reflect.Slice:
			if v.IsNil() {
				return nil, c.Unavailable
			}
		}
		messages, err := NewMessageUnit(ctx, tx, host)
		if err != nil {
			return nil, messageHostError(err)
		}
		messages.environment = environment
		send, err := NewSendUnit(ctx, tx, host)
		if err != nil {
			return nil, messageHostError(err)
		}
		book, err := contacts.NewBookUnit(ctx, tx, host)
		if err != nil {
			return nil, messageHostError(err)
		}
		return &domainUnit{
			DomainHost:  host,
			MessageUnit: messages,
			SendUnit:    send,
			BookUnit:    book,
			RefRows:     RefRows{Ctx: ctx, Tx: tx, Lookup: LockSQLReference},
			TargetRows:  alerts.TargetRows{Ctx: ctx, Tx: tx, Environment: environment, Verify: verify},
			DraftRows:   sy.DraftRows{Ctx: ctx, Tx: tx},
		}, nil
	})
}
