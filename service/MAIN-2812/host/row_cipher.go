package host

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"errors"
)

const (
	rowMaxPlain = 4 << 20
	rowMaxAAD   = 4096
	rowHeader   = 4
	rowOverhead = 28
	rowDomain   = "ultratel.host.row.v1\x00staging\x00"
)

var errRowCipher = errors.New("row cipher unavailable")

// RowKey is a transient, versioned AES-256 key.
type RowKey struct {
	Version uint32
	Bytes   [32]byte
}

// MarshalJSON prevents serialization of key material.
func (k RowKey) MarshalJSON() ([]byte, error) {
	defer clear(k.Bytes[:])
	return nil, errRowCipher
}

// RowCipher binds row encryption to one staging purpose and live authority.
type RowCipher struct {
	purpose string
	current func() bool
	acquire func(context.Context, string, uint32, bool) (RowKey, error)
}

// NewRowCipher requires a trusted local acquire callback that authenticates the
// staging owner on every call. For seal=true and version zero it must durably
// reserve one encryption before returning the active key, keeping the global
// count per key strictly below 2^32. Reads must return only the requested version.
func NewRowCipher(purpose string, current func() bool, acquire func(context.Context, string, uint32, bool) (RowKey, error)) (c *RowCipher, err error) {
	defer func() {
		if recover() != nil {
			c, err = nil, errRowCipher
		}
	}()
	switch purpose {
	case "flow", "registry", "pin", "install", "session", "restart", "mail", "contacts", "profile", "group", "room", "object":
	default:
		return nil, errRowCipher
	}
	if current == nil || acquire == nil || !current() {
		return nil, errRowCipher
	}
	return &RowCipher{purpose: purpose, current: current, acquire: acquire}, nil
}

// MarshalJSON prevents serialization of the capability.
func (RowCipher) MarshalJSON() ([]byte, error) {
	return nil, errRowCipher
}

func (c *RowCipher) live(ctx context.Context) bool {
	return c != nil && c.current != nil && c.acquire != nil &&
		chatContextLive(ctx) && c.current() && chatContextLive(ctx)
}

// Seal prefixes the random-nonce GCM frame with the big-endian key version.
func (c *RowCipher) Seal(ctx context.Context, aad, plain []byte) ([]byte, error) {
	return c.crypt(ctx, aad, plain, true)
}

// Open authenticates the frame using its exact key version.
func (c *RowCipher) Open(ctx context.Context, aad, sealed []byte) ([]byte, error) {
	return c.crypt(ctx, aad, sealed, false)
}

func (c *RowCipher) crypt(ctx context.Context, aad, input []byte, seal bool) (out []byte, err error) {
	var buf []byte
	defer func() {
		if recover() != nil || err != nil {
			clear(buf)
			clear(out)
			out, err = nil, errRowCipher
		}
	}()
	if len(aad) == 0 || len(aad) > rowMaxAAD {
		return nil, errRowCipher
	}
	var version uint32
	if seal {
		if len(input) == 0 || len(input) > rowMaxPlain {
			return nil, errRowCipher
		}
	} else {
		if len(input) <= rowHeader+rowOverhead || len(input) > rowMaxPlain+rowHeader+rowOverhead {
			return nil, errRowCipher
		}
		version = binary.BigEndian.Uint32(input)
		if version == 0 {
			return nil, errRowCipher
		}
	}
	if !c.live(ctx) {
		return nil, errRowCipher
	}
	key, err := c.acquire(ctx, c.purpose, version, seal)
	defer clear(key.Bytes[:])
	if !c.live(ctx) || err != nil || key.Version == 0 || key.Bytes == [32]byte{} || (!seal && key.Version != version) {
		return nil, errRowCipher
	}
	block, err := aes.NewCipher(key.Bytes[:])
	clear(key.Bytes[:])
	if err != nil {
		return nil, errRowCipher
	}
	gcm, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil || gcm.NonceSize() != 0 || gcm.Overhead() != rowOverhead {
		return nil, errRowCipher
	}
	auth := make([]byte, 0, len(rowDomain)+len(c.purpose)+1+rowHeader+len(aad))
	defer clear(auth[:cap(auth)])
	auth = append(auth, rowDomain...)
	auth = append(auth, c.purpose...)
	auth = append(auth, 0)
	auth = binary.BigEndian.AppendUint32(auth, key.Version)
	auth = append(auth, aad...)
	if seal {
		buf = make([]byte, rowHeader+len(input)+rowOverhead)
		binary.BigEndian.PutUint32(buf, key.Version)
	} else {
		buf = make([]byte, len(input)-rowHeader-rowOverhead)
	}
	if !c.live(ctx) {
		return nil, errRowCipher
	}
	if seal {
		out = gcm.Seal(buf[:rowHeader], nil, input, auth)
	} else {
		out, err = gcm.Open(buf[:0], nil, input[rowHeader:], auth)
	}
	if !c.live(ctx) || err != nil || len(out) != len(buf) {
		return nil, errRowCipher
	}
	return out, nil
}
