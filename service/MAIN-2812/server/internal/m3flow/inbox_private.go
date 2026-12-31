package m3flow

import (
	"context"
	"database/sql"
	"reflect"
	"time"

	c "ultratel.local/chat/internal/chatcore"
	flow "ultratel.local/chat/internal/chatflow"
	"ultratel.local/chat/internal/devices"
	p "ultratel.local/chat/internal/profile"
)

// Resolve returns only the canonical room ID to ProjectRows. Keep the
// exact opaque receipt until Stage using the current request's lifetime.
// Never substitute another cursor merely because its last room matches.
type inboxContinuation struct {
	done    <-chan struct{}
	subject [32]byte
	anchor  string
}

func (v *PrivateMessages) resolveInbox(ctx context.Context, t devices.Ticket, token string) (string, error) {
	var key inboxContinuation
	var until time.Time
	err := v.within(ctx, t, func(r *messageRead) error {
		p, err := r.permit(token, inboxPurpose, true, false)
		if err != nil {
			return err
		}
		if p.Room != "" || !privateRouteID.MatchString(p.Page.Anchor) || p.Page.Limit > 100 {
			return c.Stale
		}
		snapshot, err := r.inboxImage("")
		if err != nil {
			return err
		}
		if snapshot.snapshot != p.Page.Snapshot {
			return c.Stale
		}
		key = inboxContinuation{ctx.Done(), r.scope, p.Page.Anchor}
		until = r.until
		return nil
	})
	if err != nil {
		return "", err
	}
	receipt := &inboxReceipt{token: token}
	discard := func() { v.pending.CompareAndDelete(key, receipt) }
	// Bound abandoned continuations even for trusted internal callers with
	// no cancellation signal. No ticket or request body survives here.
	timer := time.AfterFunc(time.Until(until), discard)
	detach := context.AfterFunc(ctx, func() { timer.Stop(); discard() })
	receipt.stop = func() { timer.Stop(); detach() }
	if _, exists := v.pending.LoadOrStore(key, receipt); exists {
		receipt.stop()
		return "", c.Stale
	}
	if ctx.Err() != nil || v.closed.Load() || !until.After(time.Now()) {
		receipt.stop()
		discard()
		return "", c.Denied
	}
	return key.anchor, nil
}

func (r *messageRead) continueInbox(in flow.InboxReadRequest, consume bool) (pageBoundary, error) {
	if in.After == "" {
		return pageBoundary{}, nil
	}
	key := inboxContinuation{r.ctx.Done(), r.scope, in.After}
	ref, ok := r.host.pending.Load(key)
	if !ok || consume && !r.host.pending.CompareAndDelete(key, ref) {
		return pageBoundary{}, c.Stale
	}
	receipt := ref.(*inboxReceipt)
	if consume {
		receipt.stop()
	}
	p, err := r.permit(receipt.token, inboxPurpose, true, consume)
	if err != nil {
		return pageBoundary{}, err
	}
	if p.Page.Anchor != in.After || p.Page.Limit != in.Limit || p.Room != "" {
		return pageBoundary{}, c.Stale
	}
	return p.Page, nil
}

func validInboxRead(in flow.InboxReadRequest) bool {
	switch in.Operation {
	case flow.PeekConversationOp:
		return privateRouteID.MatchString(in.Room) && in.After == "" && in.Limit == 0
	case flow.LoadInboxOp:
		return in.Room == "" && in.Limit >= 1 && in.Limit <= 100 && (in.After == "" || privateRouteID.MatchString(in.After))
	}
	return false
}

func (v *PrivateMessages) loadInbox(ctx context.Context, tx *sql.Tx, a c.Actor, in flow.InboxReadRequest) (p.Directory, []flow.RowState, error) {
	if !validInboxRead(in) {
		return p.Directory{}, nil, c.Invalid
	}
	r, err := v.reader(ctx, tx, a)
	if err != nil {
		return p.Directory{}, nil, err
	}
	if _, err = r.continueInbox(in, false); err != nil {
		return p.Directory{}, nil, err
	}
	// domainRun.inbox owns BindInbox on this path. Preserve physical seats.
	s, states, err := r.inboxStates(in.Room)
	if err == nil {
		err = r.final()
	}
	if err != nil {
		return p.Directory{}, nil, err
	}
	return s.directory, states, nil
}

func (v *PrivateMessages) stageInbox(ctx context.Context, t devices.Ticket, in flow.InboxReadRequest, want flow.InboxReadResponse) ([]InboxHandle, string, error) {
	if !validInboxRead(in) {
		return nil, "", c.Invalid
	}
	handles := make([]InboxHandle, 0, in.Limit)
	var next string
	err := v.within(ctx, t, func(r *messageRead) error {
		cursor, err := r.continueInbox(in, true)
		if err != nil {
			return err
		}
		snap, err := r.inboxImage(in.Room)
		if err != nil {
			return err
		}
		if in.After != "" && cursor.Snapshot != snap.snapshot {
			return c.Stale
		}
		now, err := flow.ReadInbox(r.actor, snap.directory, snap.states, in)
		if err != nil {
			return err
		}
		if !reflect.DeepEqual(now, want) {
			return c.Stale
		}
		if now.Page != nil {
			for _, row := range now.Page.Rows {
				permit, err := snap.inboxBinding(row)
				if err != nil {
					return err
				}
				handle, err := r.stageView(permit)
				if err != nil {
					return err
				}
				handles = append(handles, handle)
			}
			if now.Page.More {
				if len(handles) != in.Limit || now.Page.After == "" || now.Page.After == in.After {
					return c.Stale
				}
				next, err = r.put(messagePermit{Purpose: inboxPurpose, Page: pageBoundary{Limit: in.Limit, Anchor: now.Page.After, Snapshot: snap.snapshot}})
				if err != nil {
					return err
				}
			}
		} else {
			for _, ref := range now.Refs {
				permit, _, err := r.peekBinding(snap, in.Room, ref)
				if err != nil {
					return err
				}
				handle, err := r.stageView(permit)
				if err != nil {
					return err
				}
				handles = append(handles, handle)
			}
		}
		return nil
	})
	if err != nil {
		return nil, "", err
	}
	return handles, next, nil
}
