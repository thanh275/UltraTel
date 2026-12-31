package host

import (
	"context"
	"errors"
	"regexp"
	"time"

	"github.com/livekit/protocol/auth"
	"github.com/livekit/protocol/livekit"
	"ultratel.local/chat/internal/rtc"
)

var (
	liveKitOpaqueID = regexp.MustCompile(`^[0-9a-f]{32,64}$`)
	liveKitKeyID    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)
	errLiveKitGrant = errors.New("livekit grant denied")
)

// issueLiveKit accepts only validated SFU seats and trusted per-epoch mappings.
// The adapter must recheck route, E2EE and fences before synchronous use and
// independently terminate existing media on expiry or revocation.
func issueLiveKit(ctx context.Context, g rtc.Grant, room, participant, keyID string, signing []byte) (string, error) {
	if ctx == nil || ctx.Err() != nil {
		return "", errLiveKitGrant
	}
	deadline, bounded := ctx.Deadline()
	b := g.Binding
	if !bounded || (g.Route != "sfu" && g.Route != "sfu-relay") ||
		b.Room == "" || b.Call == "" || b.Who == (rtc.Binding{}).Who ||
		b.Device == "" || b.Session == "" || b.Generation == 0 || b.Seat == 0 || g.Epoch == 0 ||
		!liveKitOpaqueID.MatchString(room) || !liveKitOpaqueID.MatchString(participant) || room == participant ||
		!liveKitKeyID.MatchString(keyID) || len(signing) < 32 ||
		g.Issued.IsZero() || !g.Until.After(g.Issued) || g.Until.Sub(g.Issued) > 20*time.Second {
		return "", errLiveKitGrant
	}
	for _, raw := range []string{b.Room, b.Call, b.Device, b.Session} {
		if room == raw || participant == raw {
			return "", errLiveKitGrant
		}
	}

	grant := auth.VideoGrant{RoomJoin: true, Room: room}
	sources := make([]livekit.TrackSource, 0, 2)
	if g.Mic {
		sources = append(sources, livekit.TrackSource_MICROPHONE)
	}
	if g.Camera {
		sources = append(sources, livekit.TrackSource_CAMERA)
	}
	grant.SetCanPublish(g.Mic || g.Camera)
	grant.SetCanPublishSources(sources)
	grant.SetCanSubscribe(true)
	grant.SetCanPublishData(false)
	grant.SetCanUpdateOwnMetadata(false)

	const margin = time.Second
	now := time.Now()
	ttl := g.Until.Sub(now) - margin
	if now.Before(g.Issued) || !now.Before(deadline) || ttl <= 0 || ctx.Err() != nil {
		return "", errLiveKitGrant
	}
	token, err := auth.NewAccessToken(keyID, string(signing)).SetIdentity(participant).SetVideoGrant(&grant).SetValidFor(ttl).ToJWT()
	finished := time.Now()
	if err != nil || token == "" || ctx.Err() != nil || !finished.Before(deadline) ||
		finished.Before(now) || finished.Sub(now) >= margin || !finished.Add(ttl).Before(g.Until) {
		return "", errLiveKitGrant
	}
	return token, nil
}
