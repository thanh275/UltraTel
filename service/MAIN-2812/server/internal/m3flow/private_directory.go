package m3flow

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"sort"

	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
	p "ultratel.local/chat/internal/profile"
)

type privateSubject struct {
	Peer                  c.Key
	Device                string
	DeviceEpoch, PinEpoch uint64
}
type privateReference struct {
	Owner, Peer c.Key
	Ticket      [32]byte
}

func accountRefDomain(owner c.Key, session, ticket, handle []byte) []any {
	return []any{"authority.private_reference.v2", "staging", owner, session, ticket, handle}
}

// Hydrate immutable mappings only for live sessions. Resolution during an
// M2 transaction never accesses SQL, an external service or the key broker.
func (b *accountRun) restore(ctx context.Context) error {
	const q = `SELECT r.handle_hash,r.account_id,r.generation,r.session_hash,r.ticket_hash,r.sealed,d.device_id,d.device_epoch,d.pin_epoch
 FROM authority.private_reference r JOIN authority.device d USING(environment,account_id,generation)
 JOIN d1.accounts a ON (a.id,a.generation)=(r.account_id,r.generation)
 JOIN authority.principal p ON (p.environment,p.account_id,p.generation,p.pin_epoch)=(d.environment,d.account_id,d.generation,d.pin_epoch)
 WHERE r.environment='staging' AND a.status='active' AND a.epoch=d.issued_epoch
 AND r.session_hash=d.session_digest AND d.unlocked AND NOT d.revoked AND NOT d.remote_locked
 AND (d.blocked_until IS NULL OR d.blocked_until<=clock_timestamp()) AND d.valid_until>clock_timestamp()
 AND NOT EXISTS (SELECT FROM authority.retired z WHERE z.environment=d.environment AND z.account_id=d.account_id AND z.generation=d.generation)`
	rows, err := b.DB.QueryContext(ctx, q)
	if err != nil {
		return c.Unavailable
	}
	defer rows.Close()
	for rows.Next() {
		var ref privateReference
		var handle, session, ticket, sealed []byte
		var sub privateSubject
		var device string
		var epoch, pin uint64
		if rows.Scan(&handle, &ref.Owner.ID, &ref.Owner.Generation, &session, &ticket, &sealed, &device, &epoch, &pin) != nil ||
			len(handle) != 32 || len(session) != 32 || len(ticket) != 32 || !ref.Owner.Valid() || !b.Current() {
			return c.Stale
		}
		copy(ref.Ticket[:], ticket)
		if accountOpen(ctx, b.People.Open, accountRefDomain(ref.Owner, session, ticket, handle), sealed, &sub) != nil || !sub.Peer.Valid() || sub.Device == "" || sub.DeviceEpoch == 0 || sub.PinEpoch == 0 {
			return c.Stale
		}
		if device != sub.Device || epoch != sub.DeviceEpoch || pin != sub.PinEpoch {
			continue
		}
		ref.Peer = sub.Peer
		k := [32]byte(handle)
		if _, exists := b.refs[k]; exists {
			return c.Stale
		}
		b.refs[k] = ref
	}
	if rows.Err() != nil || rows.Close() != nil || ctx.Err() != nil {
		return c.Unavailable
	}
	return nil
}

// IssueProfileReference is a protected producer port. Accept only an
// independently authenticated session and a subject from a trusted directory
// result. An owner's existing block is addressable to allow its removal.
func (s *PrivateAccount) IssueProfileReference(ctx context.Context, t devices.Ticket, peer c.Key) (string, error) {
	if s == nil {
		return "", c.Unavailable
	}
	b := s.run.Load()
	if !b.alive(ctx, &t) || !peer.Valid() || !t.Scope.Valid() || t.Session == "" || t.Epoch == 0 {
		return "", c.Denied
	}
	tx, err := b.DB.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return "", c.Unavailable
	}
	defer tx.Rollback()
	a, err := b.Actor(ctx, tx, t)
	if err != nil || !validSession(a) || a.Ticket != t || !b.alive(ctx, &t) {
		return "", c.Denied
	}
	key := a.Key()
	d, _, err := b.directory(ctx, tx, a, []c.Key{peer})
	if err != nil {
		return "", err
	}
	if _, err = d.Project(a, peer); err != nil && !d.People[key].Blocks[peer] {
		return "", c.Denied
	}
	// The entire reference is random and longer than any canonical account ID.
	var raw [78]byte
	defer clear(raw[:])
	if _, err = rand.Read(raw[:]); err != nil {
		return "", c.Unavailable
	}
	ref := base64.RawURLEncoding.EncodeToString(raw[:])
	h := sha256.Sum256([]byte(ref))
	session := sha256.Sum256([]byte(t.Session))
	ticket := privateHash(t)
	if len(ticket) != 32 {
		return "", c.Invalid
	}
	v := privateReference{Owner: key, Peer: peer, Ticket: [32]byte(ticket)}
	encrypted, err := accountSeal(ctx, b.People.Seal, b.People.Open, accountRefDomain(key, session[:], ticket, h[:]), privateSubject{peer, t.Scope.Device, t.Epoch, t.Scope.PinEpoch})
	if err != nil {
		return "", err
	}
	const q = `INSERT INTO authority.private_reference(environment,handle_hash,account_id,generation,ticket_hash,session_hash,sealed)
 VALUES('staging',$1,$2,$3,$4,$5,$6)`
	// Neither the vault nor the SQL writer may suspend across loss of
	// this exact local ticket. Keep the check inside the transaction,
	// before inserting, again after the actor read and before committing.
	if !b.alive(ctx, &t) || b.check(ctx, tx, a) != nil ||
		privateWrite(ctx, tx, q, h[:], key.ID, key.Generation, ticket, session[:], encrypted) != nil ||
		b.check(ctx, tx, a) != nil || !b.alive(ctx, &t) || tx.Commit() != nil || !b.alive(ctx, &t) {
		return "", c.Unavailable
	}
	// Never invoke the authority callback under the cache lock: it may
	// synchronously revoke this run and clear all references.
	b.mu.Lock()
	// Only local atomic loads while holding the lock. A context's Err
	// method can itself close this service.
	if b.owner.closed.Load() || b.owner.run.Load() != b {
		b.mu.Unlock()
		return "", c.Unavailable
	}
	if _, ok := b.refs[h]; ok {
		b.mu.Unlock()
		return "", c.Stale
	}
	b.refs[h] = v
	b.mu.Unlock()
	if !b.alive(ctx, &t) {
		b.mu.Lock()
		delete(b.refs, h)
		b.mu.Unlock()
		return "", c.Unavailable
	}
	return ref, nil
}

func (s *PrivateAccount) Resolve(ctx context.Context, t devices.Ticket, handle string) (c.Key, error) {
	if s == nil || !t.Scope.Valid() || t.Session == "" || t.Epoch == 0 || len(handle) != 104 || !preferenceRef.MatchString(handle) {
		return c.Key{}, c.Denied
	}
	b := s.run.Load()
	if !b.alive(ctx, &t) {
		return c.Key{}, c.Unavailable
	}
	digest := privateHash(t)
	b.mu.RLock()
	ref, ok := b.refs[sha256.Sum256([]byte(handle))]
	b.mu.RUnlock()
	if !ok || !ref.Peer.Valid() || len(digest) != 32 || ref.Ticket != [32]byte(digest) ||
		ref.Owner.ID != t.Scope.Account || ref.Owner.Generation != t.Scope.Generation ||
		handle == ref.Owner.ID || handle == ref.Peer.ID || !b.alive(ctx, &t) {
		return c.Key{}, c.Denied
	}
	return ref.Peer, nil
}

func accountSet(keys map[c.Key]bool) []c.Key {
	out := make([]c.Key, 0, len(keys))
	for k := range keys {
		out = append(out, k)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].ID == out[j].ID {
			return out[i].Generation < out[j].Generation
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func (b *accountRun) directory(ctx context.Context, tx *sql.Tx, a c.Actor, peers []c.Key) (p.Directory, uint64, error) {
	if err := b.check(ctx, tx, a); err != nil {
		return p.Directory{}, 0, err
	}
	owner := a.Key()
	set := map[c.Key]bool{owner: true}
	for _, k := range peers {
		set[k] = true
	}
	result := p.Directory{People: make(map[c.Key]p.Person)}
	var revision uint64
	for _, key := range accountSet(set) {
		person, rev, err := b.People.LockRecord(ctx, tx, key)
		if err != nil {
			return p.Directory{}, 0, err
		}
		if person.Key != key || !person.Active || rev == 0 {
			return p.Directory{}, 0, c.Stale
		}
		result.People[key] = person
		if key == owner {
			revision = rev
		}
	}
	if b.check(ctx, tx, a) != nil {
		return p.Directory{}, 0, c.Denied
	}
	return result, revision, nil
}
