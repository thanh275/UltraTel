package profile

import (
	"time"

	c "ultratel.local/chat/internal/chatcore"
)

func (d Directory) ViewProfile(a c.Actor, target c.Key) (map[string]any, error) {
	if !d.Live(a.Key()) || !d.Live(target) {
		return nil, c.Denied
	}
	p, err := d.Project(a, target)
	if err != nil {
		return nil, err
	}
	if p.Name == "" {
		return nil, c.Denied
	}
	out := map[string]any{"name": p.Name}
	if p.Username != "" {
		out["username"] = p.Username
	}
	if p.Phone != "" {
		out["phone"] = p.Phone
	}
	if p.Avatar != "" {
		out["avatar"] = p.Avatar
	}
	if p.Bio != "" {
		out["bio"] = p.Bio
	}
	if p.QR != "" {
		out["qr"] = p.QR
	}
	if p.Online != nil {
		out["online"] = *p.Online
	}
	if p.Last != nil && !p.Last.IsZero() {
		out["last_seen"] = p.Last.UTC().Format(time.RFC3339Nano)
	}
	return out, nil
}
