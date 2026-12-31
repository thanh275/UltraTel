package m5runtime

import (
	"bytes"
	"context"
	"crypto/ed25519"

	"ultratel.local/chat/internal/admin"
)

// A separately provisioned, mutually authenticated Mac transport only.
// Poll may signal a job and retrieve a completed receipt, never run a transfer
// inside this call. Deduplicate by environment and job ID, verify the current
// schedule and retain the original completion for retries via Finish. Errors
// are not confirmations. The transport must cap input before decoding it.
type BackupPeer interface {
	Poll(context.Context, admin.Event, admin.Schedule) (*MacProof, error)
}
type MacProof struct {
	Final      Final
	Signature  []byte
	Completion BackupCompletion
}

// Offered means a job was selected. Even a successful transport handoff is not
// Verified. Never hand out a pending job through the owner browser or chat.
type BackupResult struct{ Offered, Verified bool }

func (l *BackupLane) Cycle(ctx context.Context, peer BackupPeer) (BackupResult, error) {
	var out BackupResult
	if peer == nil || l == nil || ctx.Err() != nil {
		return out, unavailable
	}
	if l.Tick(ctx) != nil {
		return out, unavailable
	}
	e, plan, found, err := l.Pending(ctx)
	if err != nil || ctx.Err() != nil {
		return out, unavailable
	}
	if !found {
		return out, nil
	}
	out.Offered = true
	proof, err := peer.Poll(ctx, e, plan)
	if err != nil || ctx.Err() != nil {
		return out, unavailable
	}
	if proof == nil {
		return out, nil
	}
	if !sameEvent(proof.Final.Event, e) || proof.Completion.Schedule != plan || len(proof.Signature) != ed25519.SignatureSize {
		return out, unavailable
	}
	if l.Finish(ctx, proof.Final, bytes.Clone(proof.Signature), proof.Completion) != nil || ctx.Err() != nil {
		return out, unavailable
	}
	out.Verified = true
	return out, nil
}
