package m3flow

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"strings"
	"time"
	"unicode/utf8"

	c "ultratel.local/chat/internal/chatcore"
	g "ultratel.local/chat/internal/groups"
)

// EpochPackage is opaque authenticated client key material. Only the
// independently trusted local key authority may prepare it. No client key
// or plaintext is derived by the database adapter.
type EpochPackage struct {
	Room      string
	Epoch     uint64
	Recipient c.Key
	Wrapped   []byte
}
type PrepareEpoch func(context.Context, *sql.Tx, string, uint64, []c.Key) ([]EpochPackage, error)

type groupState struct {
	value    g.Group
	label    string
	packages []EpochPackage
	metadata uint64
}

type groupPayload struct {
	Value    json.RawMessage
	Label    string
	Packages []EpochPackage
}

func groupOwner(group g.Group) c.Key {
	for k, m := range group.Members {
		if m.Role == c.Owner {
			return k
		}
	}
	return c.Key{}
}

func validGroupPackages(group g.Group, packages []EpochPackage) bool {
	if len(group.Members) != len(packages) || group.Closed && packages != nil {
		return false
	}
	seen := map[string]bool{}
	for i, k := range orderedRoomKeys(group.Members) {
		x := packages[i]
		if !roomKeyValid(k) || x.Room != group.ID || x.Epoch != group.Epoch || x.Recipient != k || len(x.Wrapped) == 0 || seen[string(x.Wrapped)] {
			return false
		}
		seen[string(x.Wrapped)] = true
	}
	return true
}

func groupBytes(s roomState) ([]byte, error) {
	state := s.group
	group := state.value
	if s.room.ID != group.ID || s.room.Kind != c.Group || s.room.Version != group.Version || group.Last > s.head ||
		!validGroupPackages(group, state.packages) || !utf8.ValidString(state.label) || strings.ContainsRune(state.label, 0) ||
		group.Closed != (state.label == "") || strings.TrimSpace(state.label) != state.label {
		return nil, c.Stale
	}
	raw, err := g.EncodeRecord(group)
	if err != nil {
		return nil, err
	}
	defer clear(raw)
	data, err := json.Marshal(groupPayload{raw, state.label, state.packages})
	if err != nil || len(data) > 4<<20 {
		clear(data)
		return nil, c.Stale
	}
	return data, nil
}

func (v RoomRows) openGroup(ctx context.Context, tx *sql.Tx, s *roomState, data []byte) error {
	var x groupPayload
	if json.Unmarshal(data, &x) != nil {
		return c.Stale
	}
	defer clear(x.Value)
	group, err := g.DecodeRecord(x.Value)
	if err != nil {
		return err
	}
	s.group = groupState{value: group, label: x.Label, packages: x.Packages}
	canonical, err := groupBytes(*s)
	defer clear(canonical)
	if err != nil || !bytes.Equal(data, canonical) {
		return c.Stale
	}
	if group.Closed {
		return c.Denied
	}
	// D1 versions also change on admin lock/unlock. Check their own CAS,
	// along with the exact published label, owner and cardinality.
	const q = `SELECT version FROM d1.groups WHERE id=$1 AND status='active'
 AND owner_id=$2 AND members=$3 AND label=$4 FOR SHARE`
	if tx.QueryRowContext(ctx, q, group.ID, groupOwner(group).ID, len(group.Members), x.Label).Scan(&s.group.metadata) != nil ||
		s.group.metadata == 0 || ctx.Err() != nil {
		return c.Denied
	}
	s.room = group.Room("", time.Now().UTC())
	if s.room.ID != group.ID || s.room.Version != group.Version {
		return c.Stale
	}
	return nil
}

// GroupPackage is a single-current-recipient read. Do not expose the
// protected group record or anyone else's wrapped keys as a response.
func (v RoomRows) GroupPackage(ctx context.Context, tx *sql.Tx, a c.Actor, id string, epoch uint64) (EpochPackage, error) {
	var none EpochPackage
	k := a.Key()
	if !validSession(a) || !privateRouteID.MatchString(id) || epoch == 0 || epoch > roomLimit {
		return none, c.Denied
	}
	if err := v.authorize(ctx, tx, k, id); err != nil {
		return none, err
	}
	current, err := v.refresh(ctx, tx, a)
	if err != nil {
		return none, err
	}
	s, err := v.lock(ctx, tx, id)
	if err != nil {
		return none, err
	}
	// The decoded payload is private to this read. Detach just the requested
	// package and wipe the temporary copies, including those of other members.
	defer func() {
		for _, x := range s.group.packages {
			clear(x.Wrapped)
		}
	}()
	if s.room.Kind != c.Group || s.group.value.Closed || s.group.value.Epoch != epoch ||
		s.group.value.Banned[k] != "" || s.room.Check(current) != nil {
		return none, c.Denied
	}
	// The D1 row alone cannot attest a live, generation-matched principal.
	// Current locks and authenticates the exact profile in this transaction.
	person, live, err := v.Directory.Current(ctx, tx, k)
	if err != nil || !live || person.Key != k || !person.Active || person.Version == 0 || ctx.Err() != nil {
		return none, c.Denied
	}
	for _, x := range s.group.packages {
		if x.Recipient != k {
			continue
		}
		if x.Room != id || x.Epoch != epoch || len(x.Wrapped) == 0 {
			return none, c.Stale
		}
		x.Wrapped = bytes.Clone(x.Wrapped)
		if err = v.Directory.ConfirmCurrent(ctx, tx, person); err != nil {
			clear(x.Wrapped)
			return none, err
		}
		fresh, err := v.refresh(ctx, tx, current)
		if err != nil || fresh.Key() != k || s.room.Check(fresh) != nil || ctx.Err() != nil {
			clear(x.Wrapped)
			return none, c.Denied
		}
		return x, nil
	}
	return none, c.Stale
}
