package m4flow

import (
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	c "ultratel.local/chat/internal/chatcore"
)

type LiveGrant struct {
	Call          string
	Seat, Epoch   uint64
	Until         time.Time
	Route, Handle string
	Mic, Camera   bool
}

type LiveQuality struct {
	Call        string
	Seat, Epoch uint64
	Height      int
	Weak        bool
}

type LiveTracks struct {
	Call    string
	Visible []c.Key
}

// CallResult is trusted and scoped to one authenticated request. Each lookup
// must verify the fresh committed operation, actor, current authoritative leg
// and live transport. InstalledGrant must fail until the caller has successfully
// invoked InstallIssued. AuthorizedTracks returns only currently authorized keys.
type CallResult interface {
	InstalledGrant(c.Receipt) (LiveGrant, error)
	CurrentQuality(c.Receipt) (LiveQuality, error)
	AuthorizedTracks(c.Receipt) (LiveTracks, error)
}

func LiveResult(in Input, receipt c.Receipt, source CallResult) (map[string]any, error) {
	switch in.Cmd.Kind {
	case "issueCallGrant", "reportMedia", "roomTracks":
	default:
		return nil, c.Invalid
	}
	if !in.Cmd.Actor.Valid() || in.Cmd.ID == "" || in.Cmd.ContentBinding == "" || !publicText(in.Call) || in.Cmd.Resource != in.Call {
		return nil, c.Invalid
	}
	if receipt.Command != in.Cmd || receipt.Revision == 0 || receipt.Revision > publicMaxInt || receipt.EventID == "" || receipt.Subject != in.Call {
		return nil, c.Stale
	}
	if source == nil {
		return nil, c.Unavailable
	}
	if in.Cmd.Kind != "roomTracks" && (in.Seat == 0 || in.Seat > publicMaxInt) {
		return nil, c.Invalid
	}
	switch in.Cmd.Kind {
	case "issueCallGrant":
		g, err := source.InstalledGrant(receipt)
		if err != nil || g.Call != in.Call || g.Seat != in.Seat || g.Epoch < g.Seat || g.Epoch > publicMaxInt {
			return nil, c.Stale
		}
		until := g.Until.UTC()
		if !until.After(time.Now()) || until.Year() > 9999 {
			return nil, c.Stale
		}
		if g.Handle == "" || !utf8.ValidString(g.Handle) || utf8.RuneCountInString(g.Handle) > 4096 || strings.IndexFunc(g.Handle, unicode.IsControl) >= 0 {
			return nil, c.Invalid
		}
		switch g.Route {
		case "direct", "relay", "sfu", "sfu-relay":
		default:
			return nil, c.Invalid
		}
		return map[string]any{
			"call": g.Call, "seat": g.Seat, "epoch": g.Epoch, "until": until.Format(time.RFC3339Nano),
			"route": g.Route, "handle": g.Handle, "mic": g.Mic, "camera": g.Camera,
		}, nil
	case "reportMedia":
		if in.Epoch < in.Seat || in.Epoch > publicMaxInt {
			return nil, c.Invalid
		}
		q, err := source.CurrentQuality(receipt)
		if err != nil || q.Call != in.Call || q.Seat != in.Seat || q.Epoch != in.Epoch {
			return nil, c.Stale
		}
		switch q.Height {
		case 0, 180, 360, 720:
		default:
			return nil, c.Invalid
		}
		return map[string]any{"height": q.Height, "weak": q.Weak}, nil
	case "roomTracks":
		requested := make(map[string]c.Key, len(in.People))
		for _, k := range in.People {
			if !k.Valid() || !publicText(k.ID) {
				return nil, c.Invalid
			}
			if _, exists := requested[k.ID]; exists {
				return nil, c.Invalid
			}
			requested[k.ID] = k
		}
		t, err := source.AuthorizedTracks(receipt)
		if err != nil || t.Call != in.Call || len(t.Visible) > 10 {
			return nil, c.Stale
		}
		visible := make([]string, 0, len(t.Visible))
		for _, k := range t.Visible {
			if want, ok := requested[k.ID]; !ok || want != k {
				return nil, c.Stale
			}
			delete(requested, k.ID)
			visible = append(visible, k.ID)
		}
		return map[string]any{"visible": visible}, nil
	}
	return nil, c.Invalid
}
