package m3flow

import (
	"time"

	c "ultratel.local/chat/internal/chatcore"
	flow "ultratel.local/chat/internal/chatflow"
	m "ultratel.local/chat/internal/messages"
	p "ultratel.local/chat/internal/profile"
)

// Evaluate the actual protected content class, independently of the client
// message kind. A restart cutover applies both to the new sequence and quote.
func baseDestination(a c.Actor, x RoomContent, class string, seq, quote uint64) error {
	r := x.Room
	if seq == 0 || seq > roomLimit || r.Check(a) != nil || !x.Directory.Live(a.Key()) ||
		!r.CanSee(a.Key(), seq) || !r.Members[a.Key()].MaySend {
		return c.Denied
	}
	switch r.Kind {
	case c.Group:
		if !x.Group.Can(a.Key(), class, c.Key{}, a.At) {
			return c.Denied
		}
	case c.Direct:
		peer, ok := r.Peer(a.Key())
		if !ok || !x.Directory.ResolvePolicy(peer, a.Key(), p.Message) {
			return c.Denied
		}
		if x.Route != nil {
			if x.Route.Room.ID != r.ID {
				return c.Stale
			}
			return x.Route.Accept(a, x.Directory, peer, r.Version, seq, quote)
		}
	case c.Saved:
	default:
		return c.Denied
	}
	return nil
}

func (b *baseTx) authorizeMaterial(a c.Actor, x RoomContent, claim baseMaterial) (*m.Message, time.Time, error) {
	fail := func(err error) (*m.Message, time.Time, error) { return nil, time.Time{}, err }
	in, cmd := claim.Request, claim.Command
	v, room := in.Input, x.Room
	if cmd.Actor != a.Key() || cmd.ID == "" || !roomIndexPattern.MatchString(cmd.ContentBinding) ||
		room.ID != in.Room || v.RoomVersion != room.Version || !v.Body.Bound(a.Key(), room.ID, "message") ||
		in.CopyRoom != "" || in.CopyID != "" || in.CopyVersion != 0 || in.ShowAuthor || v.Media != (m.Reference{}) ||
		!claim.Until.After(a.At) || !claim.BodyUntil.After(a.At) {
		return fail(c.Denied)
	}
	var original *m.Message
	var seq, quoted uint64
	var end time.Time
	if id := claim.related(); id != "" {
		source, err := b.rows().Load(room.ID, id)
		if err != nil {
			return fail(err)
		}
		digest, err := baseContent(source)
		if err != nil || digest != claim.SourceHash || source.ID != id || source.Seq != claim.SourceSeq || source.Version != claim.SourceVersion ||
			source.Body != claim.Source || source.Body.Ref == v.Body.Ref || source.ContentSince == 0 ||
			source.ContentSince > source.Version {
			return fail(c.Stale)
		}
		end, err = b.visible(a, x, source)
		if err != nil {
			return fail(err)
		}
		original = &source
	} else if claim.SourceHash != ([32]byte{}) || claim.Source != (c.Sealed{}) || claim.SourceSeq != 0 || claim.SourceVersion != 0 {
		return fail(c.Stale)
	}
	switch cmd.Kind {
	case "sendMessage":
		if !copyClass(v.Kind, claim.Class) || cmd.Resource != room.ID || cmd.ID != v.ClientID || v.Kind == "poll" && room.Kind != c.Group {
			return fail(c.Invalid)
		}
		// The grant covers exactly one head and its immediate successor.
		// Only our own reservation may account for a changed head.
		if claim.SendHead >= roomLimit || claim.SendSeq != claim.SendHead+1 ||
			claim.SendPolicy == 0 || claim.SendPolicy != x.Policy.Version {
			return fail(c.Stale)
		}
		seq = claim.SendSeq
		if b.allocation.Seq == 0 {
			if x.Through != claim.SendHead {
				return fail(c.Stale)
			}
		} else if x.Through != seq || b.allocation.Seq != seq || b.head != claim.SendHead || b.allocation.Policy != claim.SendPolicy {
			return fail(c.Stale)
		}
		if original != nil {
			q := v.Quote
			if q.Source != original.ID || q.Version != original.Version || original.Seq >= seq ||
				!q.Excerpt.Bound(a.Key(), room.ID, "quote") || q.Excerpt.Ref == original.Body.Ref || q.Excerpt.Ref == v.Body.Ref ||
				!claim.QuoteUntil.After(a.At) {
				return fail(c.Denied)
			}
			quoted = original.Seq
		} else if v.Quote != (m.Quote{}) || !claim.QuoteUntil.IsZero() {
			return fail(c.Invalid)
		}
	case "editMessage":
		if claim.SendHead != 0 || claim.SendSeq != 0 || claim.SendPolicy != 0 || original == nil || original.ID != cmd.Resource || original.Author != a.Key() || original.Kind != v.Kind ||
			v.ClientID != "" || in.DraftVersion != 0 || v.Quote != (m.Quote{}) || !claim.QuoteUntil.IsZero() ||
			!copyClass("text", claim.Class) {
			return fail(c.Denied)
		}
		if _, err := m.Edit(a, x.Directory, room, *original, original.Version, v.Body); err != nil {
			return fail(err)
		}
		if room.Kind == c.Group && v.Kind != "text" && !x.Group.Can(a.Key(), v.Kind, c.Key{}, a.At) {
			return fail(c.Denied)
		}
		seq = original.Seq
		end = earlierObjectTime(end, original.Sent.Add(24*time.Hour))
	default:
		return fail(c.Denied)
	}
	if err := baseDestination(a, x, claim.Class, seq, quoted); err != nil {
		return fail(err)
	}
	fresh, err := b.fresh(a)
	if err != nil {
		return fail(err)
	}
	if err = baseDestination(fresh, x, claim.Class, seq, quoted); err != nil {
		return fail(err)
	}
	if !end.IsZero() && !end.After(fresh.At) || !claim.Until.After(fresh.At) {
		return fail(c.Stale)
	}
	return original, end, nil
}

type baseSend struct {
	content  RoomContent
	proof    baseMaterial
	boundary Boundary
	original *m.Message
	until    time.Time
}

func (b *baseTx) send(a c.Actor, in flow.Request) (baseSend, error) {
	var none baseSend
	if _, err := b.fresh(a); err != nil {
		return none, err
	}
	proof, err := b.material(a, in.Room, "sendMessage", in.Input.Body)
	if err != nil {
		return none, err
	}
	if proof.Request != in {
		return none, c.Denied
	}
	x, err := b.content(a, in.Room, proof.Class)
	if err != nil {
		return none, err
	}
	original, until, err := b.authorizeMaterial(a, x, proof)
	if err != nil {
		return none, err
	}
	limits, cap, err := b.limits(a)
	if err != nil {
		return none, err
	}
	if b.allocation.Seq != 0 && (b.request != in || b.class != proof.Class || b.policy != x.Policy ||
		b.limitVersion != limits.Revision || b.cap != cap || b.head+1 != x.Through) {
		return none, c.Stale
	}
	bound := Boundary{Membership: x.Group, Route: x.Route, RetiredPeer: x.Route != nil, Kind: proof.Class, Limits: limits}
	if x.Room.Kind == c.Direct {
		bound.Destination, _ = x.Room.Peer(a.Key())
	}
	if err = b.terminal(proof.Until, until); err != nil {
		return none, err
	}
	return baseSend{x, proof, bound, original, until}, nil
}

// Guarded calls Boundary after ResolveSend has reserved a sequence and
// locked the draft and quote. It independently checks rights and D1 limits.
func (b *baseTx) Boundary(a c.Actor, in flow.Request) (Boundary, error) {
	if b == nil || b.operation != "send" || b.checkedBoundary || b.request != in || b.allocation.Seq == 0 {
		return Boundary{}, c.Stale
	}
	b.checkedBoundary = true
	st, err := b.send(a, in)
	if err != nil {
		b.operation = "done"
		return Boundary{}, err
	}
	return st.boundary, nil
}
