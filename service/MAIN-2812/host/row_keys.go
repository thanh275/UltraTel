package host

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"math"
	"time"
)

// RowDescriptor is signed by the independent provisioning authority. The
// database contains only this descriptor, a public commitment and a counter.
// The loader must not treat a database row as a KMS path or credential.
type RowDescriptor struct {
	Environment, Purpose, KeyID                  string
	Version                                      uint32
	Epoch, MaxUses                               uint64
	Commitment                                   [32]byte
	FromMicros, SealUntilMicros, ReadUntilMicros int64
}

func RowDescriptorBytes(d RowDescriptor) ([]byte, error) {
	if d.Environment != "staging" || len(d.Purpose) == 0 || len(d.Purpose) > 32 || !originEnvironment.MatchString(d.KeyID) || d.Epoch == 0 || d.Epoch > math.MaxInt64 ||
		d.Version == 0 || d.MaxUses == 0 || d.MaxUses > math.MaxUint32 || d.Commitment == [32]byte{} ||
		d.FromMicros <= 0 || d.SealUntilMicros <= d.FromMicros || d.ReadUntilMicros < d.SealUntilMicros {
		return nil, errRowCipher
	}
	return json.Marshal(struct {
		Domain     string
		Descriptor RowDescriptor
	}{"ut.row-key.v1", d})
}

// LiveRowKey is an in-process, non-exportable handoff. Current and Release
// hold the KMS revocation fence until the authenticated cipher operation
// returns. Release must also handle partial acquisitions.
type LiveRowKey struct {
	Key     RowKey
	Current func() bool
	Release func()
}

func (LiveRowKey) MarshalJSON() ([]byte, error) { return nil, errRowCipher }

type RowAuthority struct {
	// Counters is independent of the caller's mutation transaction. Reservations
	// remain consumed even if the enclosing mutation rolls back.
	Counters *sql.DB
	Pin      [ed25519.PublicKeySize]byte
	Epoch    uint64
	Current  func() bool
	Load     func(context.Context, RowDescriptor) (LiveRowKey, error)
}

func (a RowAuthority) ready() bool {
	return a.Counters != nil && a.Epoch > 0 && a.Epoch <= math.MaxInt64 && validReleaseKey(a.Pin) &&
		a.Load != nil && a.Current != nil && a.Current()
}

func rowWindow(d RowDescriptor, at time.Time, seal bool) bool {
	until := d.ReadUntilMicros
	if seal {
		until = d.SealUntilMicros
	}
	return !at.IsZero() && at.UnixMicro() >= d.FromMicros && at.UnixMicro() < until
}

func (a RowAuthority) reserve(ctx context.Context, purpose string, version uint32, seal bool) (RowDescriptor, error) {
	var zero RowDescriptor
	if !chatContextLive(ctx) || !a.ready() || seal != (version == 0) {
		return zero, errRowCipher
	}
	tx, err := a.Counters.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return zero, errRowCipher
	}
	defer tx.Rollback()
	const q = `SELECT descriptor,signature,key_commitment,version,max_uses FROM authority.row_keys
 WHERE environment='staging' AND purpose=$1 AND epoch=$2 AND revoked_at IS NULL
 AND (($3::bigint=0 AND can_seal) OR ($3::bigint>0 AND version=$3))`
	var body, sig, commitment []byte
	var ver uint32
	var maximum uint64
	if tx.QueryRowContext(ctx, q, purpose, a.Epoch, version).Scan(&body, &sig, &commitment, &ver, &maximum) != nil ||
		len(body) == 0 || len(body) > 2048 || !ed25519.Verify(a.Pin[:], body, sig) {
		return zero, errRowCipher
	}
	var envelope struct {
		Domain     string
		Descriptor RowDescriptor
	}
	if json.Unmarshal(body, &envelope) != nil {
		return zero, errRowCipher
	}
	d := envelope.Descriptor
	exact, err := RowDescriptorBytes(d)
	if err != nil || !bytes.Equal(exact, body) || d.Purpose != purpose || d.Version != ver || !seal && ver != version ||
		d.Epoch != a.Epoch || d.MaxUses != maximum || !bytes.Equal(d.Commitment[:], commitment) {
		return zero, errRowCipher
	}
	if seal {
		var used uint64
		const spend = `SELECT authority.reserve_row_use($1,$2,$3,$4,$5,$6,$7,$8)`
		if tx.QueryRowContext(ctx, spend, d.Environment, purpose, ver, d.Epoch, commitment, body, sig, d.MaxUses).Scan(&used) != nil ||
			used == 0 || used > d.MaxUses {
			return zero, errRowCipher
		}
	}
	var now time.Time
	if tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now) != nil ||
		!rowWindow(d, now, seal) || !a.Current() || ctx.Err() != nil || tx.Commit() != nil || ctx.Err() != nil {
		return zero, errRowCipher
	}
	return d, nil
}

// ManagedCipher never releases a raw RowKey to its caller. The ordinary
// RowCipher still owns version parsing, domain binding, nonce generation,
// input limits and authenticated decryption.
type ManagedCipher struct {
	authority RowAuthority
	purpose   string
}

func (a RowAuthority) Cipher(purpose string) (ManagedCipher, error) {
	m := ManagedCipher{authority: a, purpose: purpose}
	if _, _, err := m.newUse(); err != nil {
		return ManagedCipher{}, errRowCipher
	}
	return m, nil
}

func (m ManagedCipher) MarshalJSON() ([]byte, error) { return nil, errRowCipher }

func (m ManagedCipher) Seal(ctx context.Context, aad, plain []byte) ([]byte, error) {
	return m.crypt(ctx, aad, plain, true)
}

func (m ManagedCipher) Open(ctx context.Context, aad, body []byte) ([]byte, error) {
	return m.crypt(ctx, aad, body, false)
}

// One operation holds both the live KMS lease and the SQL revocation
// lock. The seal counter is spent in a separate committed transaction
// before taking either. A failed acquisition never refunds the counter.
type rowUse struct {
	managed    ManagedCipher
	key        LiveRowKey
	descriptor RowDescriptor
	conn       *sql.Conn
	hold       *sql.Tx
	seal       bool
	started    bool
}

func (m ManagedCipher) newUse() (*rowUse, *RowCipher, error) {
	u := &rowUse{managed: m}
	cipher, err := NewRowCipher(m.purpose, u.current, u.acquire)
	return u, cipher, err
}

func (u *rowUse) current() bool {
	if !u.managed.authority.ready() {
		return false
	}
	return !u.started || u.hold != nil && u.key.Current != nil && u.key.Current() &&
		rowWindow(u.descriptor, time.Now().UTC(), u.seal)
}

func (u *rowUse) release() {
	clear(u.key.Key.Bytes[:])
	if u.conn != nil {
		defer u.conn.Close()
	}
	if u.key.Release != nil {
		defer u.key.Release()
	}
	if u.hold != nil {
		u.hold.Rollback()
	}
}

func (u *rowUse) acquire(ctx context.Context, purpose string, version uint32, seal bool) (RowKey, error) {
	if u.started || purpose != u.managed.purpose || !u.current() {
		return RowKey{}, errRowCipher
	}
	u.started, u.seal = true, seal
	a := u.managed.authority
	d, err := a.reserve(ctx, purpose, version, seal)
	if err != nil || !a.ready() || !chatContextLive(ctx) {
		return RowKey{}, errRowCipher
	}
	u.descriptor = d
	body, err := RowDescriptorBytes(d)
	if err != nil {
		return RowKey{}, errRowCipher
	}
	// Pool acquisition and every statement use the caller deadline. Only the
	// transaction lifetime is independent. Automatic rollback on cancellation
	// must not release the revocation lock while key bytes are in use.
	u.conn, err = a.Counters.Conn(ctx)
	if err != nil || !a.ready() || !chatContextLive(ctx) {
		return RowKey{}, errRowCipher
	}
	u.hold, err = u.conn.BeginTx(context.WithoutCancel(ctx), &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return RowKey{}, errRowCipher
	}
	const hold = `SELECT locked_at,attestation FROM authority.hold_row_key($1,$2,$3,$4,$5,$6,$7,$8)`
	var at time.Time
	var signature []byte
	if u.hold.QueryRowContext(ctx, hold, d.Environment, purpose, d.Version, d.Epoch, d.Commitment[:], body, d.MaxUses, seal).Scan(&at, &signature) != nil ||
		!ed25519.Verify(a.Pin[:], body, signature) || !rowWindow(d, at, seal) || !a.ready() || !chatContextLive(ctx) {
		return RowKey{}, errRowCipher
	}
	u.key, err = a.Load(ctx, d)
	if err != nil || u.key.Release == nil || !u.current() || !chatContextLive(ctx) || u.key.Key.Version != d.Version || u.key.Key.Bytes == [32]byte{} {
		return RowKey{}, errRowCipher
	}
	actual := sha256.Sum256(u.key.Key.Bytes[:])
	if subtle.ConstantTimeCompare(actual[:], d.Commitment[:]) != 1 {
		return RowKey{}, errRowCipher
	}
	return u.key.Key, nil
}

func (m ManagedCipher) crypt(ctx context.Context, aad, input []byte, seal bool) (out []byte, err error) {
	defer func() {
		if recover() != nil || err != nil {
			clear(out)
			out = nil
			err = errRowCipher
		}
	}()
	u, cipher, err := m.newUse()
	if err != nil {
		return nil, errRowCipher
	}
	defer func() {
		u.release()
		if err == nil && (!m.authority.ready() || !rowWindow(u.descriptor, time.Now().UTC(), seal) || !chatContextLive(ctx)) {
			err = errRowCipher
		}
	}()
	if seal {
		out, err = cipher.Seal(ctx, aad, input)
	} else {
		out, err = cipher.Open(ctx, aad, input)
	}
	// Confirm the lock survived the operation before returning anything.
	var now time.Time
	if err != nil || !u.started || u.seal != seal || !u.current() ||
		u.hold.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now) != nil ||
		!rowWindow(u.descriptor, now, seal) || !u.current() || !chatContextLive(ctx) || u.hold.Commit() != nil || !u.current() || !chatContextLive(ctx) {
		clear(out)
		return nil, errRowCipher
	}
	return out, nil
}
