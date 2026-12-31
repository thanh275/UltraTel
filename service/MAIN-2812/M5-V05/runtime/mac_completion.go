package m5runtime

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"reflect"
	"time"

	"ultratel.local/chat/internal/admin"
	"ultratel.local/chat/internal/backup"
)

// SignMacCompletion is a one-shot operation of the authenticated Mac producer
// after durable capture and history CAS. The producer must own the exclusive
// job claim and independently bind current and readBack to this exact event.
// Retain the original proof durably before offering it to Poll. On ambiguous
// failure reconcile the original operation instead of invoking the signer again.
func SignMacCompletion(ctx context.Context, pins ReceiptPins, event admin.Event, completion BackupCompletion,
	signer crypto.Signer, readBack func(context.Context, string, string) (BackupCompletion, error),
	current func(context.Context) bool) (proof MacProof, err error) {
	defer func() {
		if recover() != nil {
			proof = MacProof{}
			err = unavailable
		}
	}()
	fail := MacProof{}
	if nilChatPort(ctx) || nilChatPort(signer) || current == nil || readBack == nil ||
		event.Environment != pins.Environment || event.Created.Location() != time.UTC || ctx.Err() != nil {
		return fail, unavailable
	}
	deadline, ok := ctx.Deadline()
	if !ok || ctx.Done() == nil {
		return fail, unavailable
	}
	live := func() bool {
		return ctx.Err() == nil && time.Now().Before(deadline) && current(ctx) && ctx.Err() == nil && time.Now().Before(deadline)
	}
	seen := make(map[[ed25519.PublicKeySize]byte]bool)
	for _, key := range []ed25519.PublicKey{pins.Mac, pins.Control, pins.Notice} {
		if len(key) != ed25519.PublicKeySize {
			return fail, unavailable
		}
		k := [ed25519.PublicKeySize]byte(key)
		if k == ([ed25519.PublicKeySize]byte{}) || seen[k] {
			return fail, unavailable
		}
		seen[k] = true
	}
	mac := bytes.Clone(pins.Mac)
	if !live() {
		return fail, unavailable
	}
	public, ok := signer.Public().(ed25519.PublicKey)
	if !ok || !bytes.Equal(public, mac) || !live() {
		return fail, unavailable
	}
	check := backupBinding{env: pins.Environment, mac: mac, seen: make(map[string]struct{})}
	if !check.selectBackup(event, completion.Schedule) {
		return fail, unavailable
	}
	manifest, err := backup.Seal(completion.Pin)
	if err != nil || manifest.Environment != pins.Environment || manifest.At.Location() != time.UTC ||
		manifest.At.Nanosecond()%1000 != 0 || manifest.At.Before(event.Created) ||
		!manifest.At.After(completion.Schedule.Previous) {
		return fail, unavailable
	}
	completion.Pin.Manifest = manifest
	receipt := completion.Receipt
	if receipt.Environment != pins.Environment || receipt.Snapshot != manifest.ID ||
		receipt.At.Location() != time.UTC || receipt.At.Nanosecond()%1000 != 0 ||
		receipt.At.Before(manifest.At) || receipt.At.After(time.Now()) ||
		receipt.Watermark != manifest.Ledger || receipt.Items != len(manifest.Items) ||
		receipt.Bytes != manifest.Bytes || !live() {
		return fail, unavailable
	}
	original, err := readBack(ctx, pins.Environment, event.ID)
	if err != nil || !live() {
		return fail, unavailable
	}
	original.Pin.Manifest, err = backup.Seal(original.Pin)
	if err != nil || !reflect.DeepEqual(original, completion) {
		return fail, unavailable
	}
	digest, err := payloadDigest(original)
	if err != nil {
		return fail, unavailable
	}
	final := Final{Domain: "UltraTel/D1/final/v1", Event: event, Outcome: "verified", At: receipt.At, PayloadSHA256: digest}
	data, err := json.Marshal(final)
	defer clear(data)
	if err != nil || !live() {
		return fail, unavailable
	}
	signature, err := signer.Sign(rand.Reader, data, crypto.Hash(0))
	if err != nil || len(signature) != ed25519.SignatureSize || !live() {
		return fail, unavailable
	}
	signed := MacProof{Final: final, Signature: bytes.Clone(signature), Completion: original}
	// remember repeats the receiver-side verifyRecord and manifest checks
	// and detaches the bytes and items before ownership changes.
	if !check.remember(signed, live) || check.proof == nil || !live() {
		return fail, unavailable
	}
	return *check.proof, nil
}
