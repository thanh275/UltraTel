package m3flow

import (
	"context"
	"database/sql"
	"time"

	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
	"ultratel.local/chat/internal/media"
	"ultratel.local/chat/internal/quota"
)

// ObjectHost resolves reservations within the current ticket's scope. Transfer
// collects immutable protected inventory for finishObject before SQL begins.
// Result reads the current authorized DB result for the exact committed receipt
// and ticket, including the original publication source and fresh reference.
type ObjectHost interface {
	LibraryHost
	Current(context.Context, devices.Ticket) bool
	ObjectFor(context.Context, devices.Ticket, string) (string, error)
	Transfer(context.Context, devices.Ticket, c.Command, TransferRequest) (OpenTransfer, error)
	Publication(context.Context, devices.Ticket, c.Command, Publication) (OpenPublication, error)
	Result(context.Context, devices.Ticket, c.Receipt) (ObjectResult, error)
}

type objectLibrary struct {
	LibraryHost
	current func() bool
}

func (l objectLibrary) Load(ctx context.Context, tx *sql.Tx, a c.Actor, room, category, cursor string) (LibraryWindow, error) {
	if !l.current() {
		return LibraryWindow{}, c.Denied
	}
	w, err := l.LibraryHost.Load(ctx, tx, a, room, category, cursor)
	if !l.current() {
		return LibraryWindow{}, c.Denied
	}
	return w, err
}

func (l objectLibrary) Stage(ctx context.Context, tx *sql.Tx, a c.Actor, w LibraryWindow, entries []media.Entry) (string, string, error) {
	if !l.current() {
		return "", "", c.Denied
	}
	page, next, err := l.LibraryHost.Stage(ctx, tx, a, w, entries)
	if !l.current() {
		return "", "", c.Denied
	}
	return page, next, err
}

func objectStageError(err error) error {
	switch err {
	case c.Invalid, c.Denied, c.Stale, quota.Insufficient:
		return err
	default:
		return c.Unavailable
	}
}

func (api M2API) DispatchObject(ctx context.Context, t devices.Ticket, op, key string, body []byte, host ObjectHost) (map[string]any, error) {
	if ctx == nil || ctx.Err() != nil || api.DB == nil || api.Authority == nil || host == nil {
		return nil, c.Unavailable
	}
	current := func() bool {
		return ctx.Err() == nil && host.Current(ctx, t) && ctx.Err() == nil
	}
	in, err := ParseObject(op, t, key, body, func(reservation string) (string, error) {
		if !current() {
			return "", c.Denied
		}
		object, err := host.ObjectFor(ctx, t, reservation)
		if !current() {
			return "", c.Denied
		}
		return object, err
	})
	if err != nil {
		return nil, objectStageError(err)
	}
	if !current() {
		return nil, c.Denied
	}
	if op == "listMedia" {
		out, err := api.ListMedia(ctx, t, in.Room, in.Category, in.Cursor, objectLibrary{host, current})
		if !current() {
			return nil, c.Denied
		}
		if err != nil {
			return nil, objectStageError(err)
		}
		return out, nil
	}

	var cmd c.Command
	var receipt c.Receipt
	if op == "publishAttachment" {
		cmd, err = in.Publish.Command(t, key)
		if err != nil {
			return nil, c.Invalid
		}
		open, prepareErr := host.Publication(ctx, t, cmd, in.Publish)
		if !current() {
			return nil, c.Denied
		}
		if prepareErr != nil || open == nil {
			return nil, objectStageError(prepareErr)
		}
		receipt, err = api.PublishMedia(ctx, t, key, in.Publish, open)
	} else {
		cmd, err = in.Transfer.Command(t, key)
		if err != nil {
			return nil, c.Invalid
		}
		open, prepareErr := host.Transfer(ctx, t, cmd, in.Transfer)
		if !current() {
			return nil, c.Denied
		}
		if prepareErr != nil || open == nil {
			return nil, objectStageError(prepareErr)
		}
		receipt, err = api.CommitTransfer(ctx, t, key, in.Transfer, open)
	}
	if !current() {
		return nil, c.Denied
	}
	if err != nil {
		return nil, objectStageError(err)
	}
	if receipt.Command != cmd {
		return nil, c.Stale
	}
	result, err := host.Result(ctx, t, receipt)
	if !current() {
		return nil, c.Denied
	}
	if err != nil {
		return nil, objectStageError(err)
	}
	if op == "publishAttachment" && (result.Object != in.Publish.Object || result.Source != in.Publish.Source || result.Reference == "" || result.Reference == in.Publish.Source) {
		return nil, c.Denied
	}
	return ObjectReply(t, cmd, receipt, result, time.Now())
}
