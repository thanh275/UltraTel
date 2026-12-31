package m3flow

import (
	"context"
	"database/sql"
	"slices"
	"time"

	"ultratel.local/chat/internal/admin"
	"ultratel.local/chat/internal/alerts"
	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
)

// Admin signatures and original device handoffs have independent validators.
// This reader never sends, acknowledges delivery or loads message contents.
type noticeRecord struct {
	event                     admin.Event
	ref, digest, kind, signed string
	staged                    time.Time
	signature                 []byte
	security                  bool
}
type noticeFeed map[string]alerts.Notice

func (s noticeFeed) VerifiedNotice(id string) (alerts.Notice, error) {
	n, ok := s[id]
	if !ok || id == "" || id != n.ID {
		return alerts.Notice{}, c.Denied
	}
	return n, nil
}

type noticeWindow struct {
	feed      noticeFeed
	ids       []string
	revisions []uint64
	next      messagePermit
}

func (r *messageRead) noticePage(cursor, only string, consume bool) (noticeWindow, error) {
	var none noticeWindow
	room, err := r.officialSeat()
	if err != nil {
		return none, err
	}
	if room.ID == "" {
		return none, c.Denied
	}
	var before any
	var anchor string
	if cursor != "" {
		p, e := r.permit(cursor, officialPurpose, true, consume)
		if e != nil {
			return none, e
		}
		if p.Room != room.ID || p.Page.Version != room.Version || p.Page.Limit != 100 || p.Page.Created.IsZero() || p.Page.Anchor == "" || only != "" {
			return none, c.Stale
		}
		before, anchor = p.Page.Created, p.Page.Anchor
		// Seen anchors remain usable. Reauthenticate the delivery in this
		// exact room and session, even when the anchor is now hidden as seen.
		if !roomIndexPattern.MatchString(p.View.Subject) {
			return none, c.Stale
		}
		prev, err := r.noticeBatch(room, nil, "", p.View.Subject, true)
		if err != nil {
			return none, err
		}
		if len(prev) != 1 || prev[0].ref != p.View.Subject || prev[0].event.ID != anchor ||
			!prev[0].event.Created.Equal(p.Page.Created) {
			return none, c.Stale
		}
		if _, err = r.verifiedOfficial(room, prev[0]); err != nil {
			return none, err
		}
	}
	batch, err := r.noticeBatch(room, before, anchor, only, false)
	if err != nil {
		return none, err
	}
	page := noticeWindow{feed: noticeFeed{}, ids: make([]string, 0, len(batch))}
	for index, z := range batch {
		e := z.event
		if _, exists := page.feed[z.ref]; exists {
			return none, c.Stale
		}
		n, err := r.verifiedOfficial(room, z)
		if err != nil {
			return none, err
		}
		page.feed[z.ref] = n
		if index == 100 {
			delete(page.feed, z.ref)
			tail := batch[index-1]
			page.next = messagePermit{Purpose: officialPurpose, Room: room.ID, View: viewBinding{Subject: tail.ref},
				Page: pageBoundary{Limit: 100, Version: room.Version, Anchor: tail.event.ID, Created: tail.event.Created}}
			break
		}
		page.ids = append(page.ids, z.ref)
		page.revisions = append(page.revisions, uint64(e.Revision))
	}
	return page, nil
}

func (v *PrivateMessages) loadOfficial(ctx context.Context, tx *sql.Tx, a c.Actor, cursor string) (alerts.TrustedFeed, []string, map[string]bool, error) {
	r, err := v.reader(ctx, tx, a)
	if err != nil {
		return nil, nil, nil, err
	}
	page, err := r.noticePage(cursor, "", false)
	if err == nil {
		err = r.final()
	}
	if err != nil {
		return nil, nil, nil, err
	}
	// SQL excluded every seen ID for this actor before applying LIMIT.
	return page.feed, page.ids, map[string]bool{}, nil
}
func (v *PrivateMessages) projectOfficial(ctx context.Context, t devices.Ticket, cursor string, refs []string) ([]uint64, string, error) {
	var next string
	var revisions []uint64
	err := v.within(ctx, t, func(r *messageRead) error {
		page, e := r.noticePage(cursor, "", true)
		if e != nil {
			return e
		}
		if !slices.Equal(page.ids, refs) {
			return c.Stale
		}
		revisions = page.revisions
		if page.next.Purpose != "" {
			next, e = r.put(page.next)
		}
		return e
	})
	if err != nil {
		return nil, "", err
	}
	return revisions, next, nil
}

// MarkNoticeSeen is a recipient-local read acknowledgement, separate
// from provider acceptance and the independent signed admin receipt.
func (v *PrivateMessages) MarkNoticeSeen(ctx context.Context, t devices.Ticket, ref string, version uint64) error {
	if !roomIndexPattern.MatchString(ref) || version == 0 || version > roomLimit {
		return c.Invalid
	}
	return v.within(ctx, t, func(r *messageRead) error {
		page, err := r.noticePage("", ref, false)
		if err != nil {
			return err
		}
		if len(page.ids) != 1 || page.ids[0] != ref || page.revisions[0] != version {
			return c.Stale
		}
		k := r.actor.Key()
		return roomExec(ctx, r.tx, `INSERT INTO authority.notice_seen(environment,owner_id,generation,reference,revision)
 VALUES($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING`, r.service.rooms.Environment, k.ID, k.Generation, ref, version)
	})
}
