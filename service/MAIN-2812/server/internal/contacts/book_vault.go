package contacts

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/gob"
	"encoding/json"
	"io"
	"math"
	"regexp"
	"strings"
	"time"

	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
	p "ultratel.local/chat/internal/profile"
)

// ContactVault is a dedicated, versioned authenticated row cipher. Its keys,
// the subscription MAC key, the OS verifier pin and A1 phone index are distinct.
type ContactVault interface {
	Seal(context.Context, []byte, []byte) ([]byte, error)
	Open(context.Context, []byte, []byte) ([]byte, error)
}

// PersonStore is the existing registration/profile authority. Methods lock
// the canonical rows in the supplied transaction. PublishContacts updates
// only the one-way projection, preserving version and privacy settings.
// QR must resolve one live, unique, exact QR. No network calls or DTO data.
type PersonStore interface {
	LockPerson(context.Context, *sql.Tx, c.Key) (p.Person, error)
	PublishContacts(context.Context, *sql.Tx, c.Key, uint64, map[c.Key]bool) error
	QR(context.Context, *sql.Tx, string) (c.Key, error)
}

type ContactAuthority struct {
	Environment string
	Current     func() bool
	Vault       ContactVault
	People      PersonStore
	Actor       func(context.Context, *sql.Tx, devices.Ticket) (c.Actor, error)
	// A1's local versioned metadata index. Never derive subscription tags from it.
	PhoneIndex func(context.Context, string, string) (string, error)
	// Acquire only the dedicated stable key for this environment. A key change
	// requires an atomic reindex or explicit invalidation and fresh user sync.
	SubscriptionKey func(context.Context, string) ([32]byte, error)
	PermissionPin   [ed25519.PublicKeySize]byte
	PermissionTTL   time.Duration
}

// Repository is immutable after construction. No actor, plaintext book,
// device, or transaction is cached here.
type Repository struct{ auth ContactAuthority }

var (
	contactNumber = regexp.MustCompile(`^\+?[0-9]{6,15}$`)
	contactIndex  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	contactID     = regexp.MustCompile(`^[A-Za-z0-9_-]{1,256}$`)
)

func validContactKey(k c.Key) bool {
	return k.Valid() && k.Generation <= math.MaxInt64 && contactID.MatchString(k.ID)
}

func OpenRepository(a ContactAuthority) (*Repository, error) {
	if !contactID.MatchString(a.Environment) || a.Current == nil || !a.Current() ||
		registrationJoinNil(a.Vault) || registrationJoinNil(a.People) || a.Actor == nil || a.PhoneIndex == nil ||
		a.SubscriptionKey == nil || a.PermissionPin == [32]byte{} ||
		a.PermissionTTL <= 0 || a.PermissionTTL%time.Microsecond != 0 {
		return nil, c.Unavailable
	}
	return &Repository{auth: a}, nil
}

func (r *Repository) live(ctx context.Context, tx *sql.Tx) bool {
	return r != nil && !registrationJoinNil(ctx) && ctx.Err() == nil && tx != nil && r.auth.Current != nil && r.auth.Current() && ctx.Err() == nil
}

func (r *Repository) lock(ctx context.Context, tx *sql.Tx) error {
	if !r.live(ctx, tx) {
		return c.Unavailable
	}
	var rev int64
	if tx.QueryRowContext(ctx, `SELECT revision FROM d1.control WHERE singleton AND environment=$1
 AND current_setting('transaction_isolation')='serializable' FOR SHARE`, r.auth.Environment).Scan(&rev) != nil || rev <= 0 || !r.live(ctx, tx) {
		return c.Unavailable
	}
	return nil
}

func (r *Repository) actor(ctx context.Context, tx *sql.Tx, a c.Actor) error {
	if !r.live(ctx, tx) {
		return c.Unavailable
	}
	if a.Authorize() != nil || !validContactKey(a.Key()) {
		return c.Denied
	}
	current, err := r.auth.Actor(ctx, tx, a.Ticket)
	if err != nil || current.Ticket != a.Ticket || current.Authorize() != nil || !r.live(ctx, tx) {
		return c.Denied
	}
	return nil
}

// This tuple is authenticated independently of the SQL metadata. Swapping
// ciphertext between roles, owners, revisions, generations or events fails.
type rowIdentity struct {
	Purpose, Environment string
	Owner, Target        c.Key
	Revision, Consent    uint64
	Event                string
}

func (r *Repository) seal(ctx context.Context, tx *sql.Tx, id rowIdentity, record any) ([]byte, error) {
	if !r.live(ctx, tx) || id.Environment != r.auth.Environment {
		return nil, c.Unavailable
	}
	aad, err := json.Marshal(id)
	if err != nil {
		return nil, c.Invalid
	}
	var b bytes.Buffer
	defer func() { clear(b.Bytes()) }()
	if gob.NewEncoder(&b).Encode(record) != nil || b.Len() > 4<<20 {
		return nil, c.Unavailable
	}
	input := bytes.Clone(b.Bytes())
	defer clear(input)
	encrypted, err := r.auth.Vault.Seal(ctx, aad, input)
	if err != nil || bytes.Equal(encrypted, b.Bytes()) || len(encrypted) <= 32 || len(encrypted) > (4<<20)+32 || !r.live(ctx, tx) {
		return nil, c.Unavailable
	}
	return bytes.Clone(encrypted), nil
}

func (r *Repository) open(ctx context.Context, tx *sql.Tx, id rowIdentity, encrypted []byte, out any) error {
	if !r.live(ctx, tx) || id.Environment != r.auth.Environment || len(encrypted) <= 32 || len(encrypted) > (4<<20)+32 {
		return c.Unavailable
	}
	aad, err := json.Marshal(id)
	if err != nil {
		return c.Invalid
	}
	raw, err := r.auth.Vault.Open(ctx, aad, encrypted)
	defer clear(raw)
	if err != nil || len(raw) == 0 || len(raw) > 4<<20 || !r.live(ctx, tx) {
		return c.Unavailable
	}
	// Decode only after authentication. Reject concatenated rows.
	d := gob.NewDecoder(bytes.NewReader(raw))
	if d.Decode(out) != nil || d.Decode(nil) != io.EOF {
		return c.Unavailable
	}
	return nil
}

func (r *Repository) tag(ctx context.Context, tx *sql.Tx, owner c.Key, number string) ([]byte, error) {
	if !r.live(ctx, tx) {
		return nil, c.Unavailable
	}
	if !validContactKey(owner) || !contactNumber.MatchString(number) {
		return nil, c.Invalid
	}
	key, err := r.auth.SubscriptionKey(ctx, r.auth.Environment)
	defer clear(key[:])
	if err != nil || key == [32]byte{} || !r.live(ctx, tx) {
		return nil, c.Unavailable
	}
	raw, err := json.Marshal(struct {
		Purpose, Environment string
		Owner                c.Key
		Phone                string
	}{"m2.contact.subscription.v1", r.auth.Environment, owner, number})
	defer clear(raw)
	if err != nil {
		return nil, c.Invalid
	}
	mac := hmac.New(sha256.New, key[:])
	mac.Write(raw)
	result := mac.Sum(nil)
	if [32]byte(result) == [32]byte{} || !r.live(ctx, tx) {
		return nil, c.Unavailable
	}
	return result, nil
}

func (r *Repository) phone(ctx context.Context, tx *sql.Tx, number string) (string, error) {
	if !r.live(ctx, tx) {
		return "", c.Unavailable
	}
	if !contactNumber.MatchString(number) {
		return "", c.Invalid
	}
	index, err := r.auth.PhoneIndex(ctx, r.auth.Environment, number)
	if err != nil || !contactIndex.MatchString(index) || index == strings.Repeat("0", 64) || !r.live(ctx, tx) {
		return "", c.Unavailable
	}
	return index, nil
}

func oneContact(res sql.Result, err error) error {
	if err != nil || res == nil {
		return c.Unavailable
	}
	n, err := res.RowsAffected()
	if err != nil {
		return c.Unavailable
	}
	if n != 1 {
		return c.Stale
	}
	return nil
}
