package m5runtime

import (
	"context"
	"sync"
	"time"
)

// The paired device supervisor supplies a live private-channel observation.
// A disconnect, re-pair or revocation must advance its persistent epoch.
type MacState struct {
	Principal       Principal
	Epoch           uint64
	Paired, Private bool
}
type ObserveMac func(context.Context, Principal) (MacState, error)

// ConsumeMFA must verify and consume this exact challenge atomically, once,
// outside HTTP. Never substitute a forwarded header or a browser approval.
type ConsumeMFA func(context.Context, Intent) (Proof, error)

type boundPresence struct {
	who     Principal
	observe ObserveMac
	consume ConsumeMFA
	mu      sync.Mutex
	last    uint64
	lost    bool
}

func BindPresence(p Principal, observe ObserveMac, consume ConsumeMFA) (Presence, error) {
	if !label.MatchString(p.Owner) || !label.MatchString(p.Environment) || !digest.MatchString(p.Mac) || observe == nil || consume == nil {
		return nil, unavailable
	}
	return &boundPresence{who: p, observe: observe, consume: consume}, nil
}

func (b *boundPresence) Live(ctx context.Context, p Principal) (uint64, error) {
	if b == nil || ctx == nil || ctx.Err() != nil || p != b.who {
		return 0, unavailable
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if ctx.Err() != nil {
		return 0, unavailable
	}
	s, err := b.observe(ctx, p)
	if err != nil || s.Principal != p || !s.Paired || !s.Private || s.Epoch == 0 || s.Epoch < b.last {
		if err == nil && s.Principal == p && s.Epoch > b.last {
			b.last = s.Epoch
		}
		b.lost = true
		return 0, unavailable
	}
	if ctx.Err() != nil || (b.lost && s.Epoch == b.last) {
		return 0, unavailable
	}
	b.last, b.lost = s.Epoch, false
	return s.Epoch, nil
}

func (b *boundPresence) Confirm(ctx context.Context, x Intent) (Proof, error) {
	enter := x.Purpose == "enter" && x.Binding == ""
	commit := x.Purpose == "commit" && digest.MatchString(x.Binding)
	if (!enter && !commit) || x.Epoch == 0 || !digest.MatchString(x.Nonce) || !digest.MatchString(x.SessionDigest) {
		return Proof{}, unavailable
	}
	epoch, err := b.Live(ctx, x.Principal)
	if err != nil || epoch != x.Epoch {
		return Proof{}, unavailable
	}
	start := time.Now()
	proof, err := b.consume(ctx, x)
	if err != nil || ctx.Err() != nil || proof.Intent != x || !proof.UserVerified || !proof.PhishingResistant || proof.VerifiedAt.Before(start.UTC()) || proof.VerifiedAt.After(time.Now().UTC()) {
		return Proof{}, unavailable
	}
	epoch, err = b.Live(ctx, x.Principal)
	if err != nil || epoch != x.Epoch || ctx.Err() != nil || time.Since(start) > time.Minute {
		return Proof{}, unavailable
	}
	return proof, nil
}
