package restart

import (
	"crypto/sha256"
	"encoding/json"
	"time"

	a "ultratel.local/chat/internal/access"
	c "ultratel.local/chat/internal/chatcore"
	d "ultratel.local/chat/internal/devices"
)

// Only the SQL PIN writer can supply the one-use fresh-login actor.
// Pin the entire pre-existing revoked device without retaining its old
// session in the restart envelope. The digest is covered by origin sealing.
type priorRevocation struct {
	Original a.Request
	At       time.Time
	Image    [sha256.Size]byte
}

func deviceImage(m d.Device) ([sha256.Size]byte, error) {
	raw, err := json.Marshal(m)
	defer clear(raw)
	if err != nil {
		return [sha256.Size]byte{}, c.Unavailable
	}
	return sha256.Sum256(raw), nil
}

func (p *priorRevocation) matches(req a.Request, reg d.Registry) bool {
	if p == nil || p.Original != req || p.At.IsZero() || p.Image == [sha256.Size]byte{} ||
		!reg.EraseSet || reg.Scope(req.Scope.Device) != req.Scope {
		return false
	}
	m, ok := reg.Machines[req.Scope.Device]
	if !ok || m.ID != req.Scope.Device || !m.Revoked || m.Remote || m.Unlocked ||
		!m.Attempts.For(req.Scope) || p.At.Before(m.Attempts.Until) || p.At.Before(m.Info.LastSeen) {
		return false
	}
	image, err := deviceImage(m)
	return err == nil && image == p.Image
}
