package m3flow

import (
	"context"
	"database/sql"
	"reflect"
	"strings"

	c "ultratel.local/chat/internal/chatcore"
	p "ultratel.local/chat/internal/profile"
)

func profileIntent(u p.Update) []byte {
	v := u.Person
	return privateHash([]any{v.Key, v.Version, v.Name, v.Username, v.Avatar, v.Bio, u.Names, u.ReleaseAvatar})
}

// Active and locked D1 accounts own their names. Only the former names of
// moved accounts live in private_name. Never replace the whole claim map.
func lockAccountName(ctx context.Context, tx *sql.Tx, a c.Actor, d *p.Directory, username string) error {
	old := strings.ToLower(d.People[a.Key()].Username)
	name := strings.ToLower(username)
	if old == "" || len(name) < 5 || len(name) > 32 {
		return c.Invalid
	}
	d.Names = map[string]p.Claim{old: {Holder: a.Key()}}
	if name == old {
		return nil
	}
	var owner c.Key
	const active = `SELECT id,generation FROM d1.accounts WHERE status<>'terminated'
  AND lower(username COLLATE "C")=$1 FOR SHARE`
	if err := tx.QueryRowContext(ctx, active, name).Scan(&owner.ID, &owner.Generation); err != sql.ErrNoRows {
		if err != nil {
			return c.Unavailable
		}
		return c.Stale
	}
	var claim p.Claim
	const held = `SELECT account_id,generation,until_at FROM authority.private_name
  WHERE environment='staging' AND username=$1 FOR UPDATE`
	err := tx.QueryRowContext(ctx, held, name).Scan(&claim.Holder.ID, &claim.Holder.Generation, &claim.Until)
	if err == nil {
		if !claim.Holder.Valid() || claim.Until.IsZero() {
			return c.Stale
		}
		d.Names[name] = claim
	} else if err != sql.ErrNoRows {
		return c.Unavailable
	}
	return nil
}

func (s *PrivateAccount) EditProfile(ctx context.Context, tx *sql.Tx, a c.Actor, input p.Patch) (p.Directory, p.AvatarAccess, error) {
	if s == nil {
		return p.Directory{}, nil, c.Unavailable
	}
	b := s.run.Load()
	d, locked, err := b.directory(ctx, tx, a, nil)
	if err != nil {
		return p.Directory{}, nil, err
	}
	old := d.People[a.Key()]
	if err = lockAccountName(ctx, tx, a, &d, input.Username); err != nil {
		return p.Directory{}, nil, err
	}
	u, err := d.UpdateProfile(a, old.Version, input)
	if err != nil {
		return p.Directory{}, nil, err
	}
	intent := accountIntent{Direct: profileIntent(u)}
	// HTTP omission preserves values. Direct editProfile permits explicit
	// clearing; private_edit_finish checks which operation finally committed.
	if input.Avatar == "" {
		u.Person.Avatar = old.Avatar
		u.ReleaseAvatar = ""
	}
	if input.Bio == "" && !input.ClearBio {
		u.Person.Bio = old.Bio
	}
	intent.HTTP = profileIntent(u)
	if err = b.stage(ctx, tx, a, accountEdit{"profile", locked, u.Person.Version}, intent); err != nil {
		return p.Directory{}, nil, err
	}
	return d, b.avatarAccess(ctx, tx, a, old, input.Avatar), nil
}

func storeAccountName(ctx context.Context, tx *sql.Tx, a c.Actor, old p.Person, u p.Update) error {
	next, k := u.Person, a.Key()
	from, to := strings.ToLower(old.Username), strings.ToLower(next.Username)
	if u.Names[to] != (p.Claim{Holder: k}) {
		return c.Stale
	}
	var version uint64
	const lock = `SELECT version FROM d1.accounts WHERE id=$1 AND generation=$2 AND status='active'
 AND label=$3 AND username=$4 AND version BETWEEN 1 AND 9007199254740990 FOR UPDATE`
	if tx.QueryRowContext(ctx, lock, k.ID, k.Generation, old.Name, old.Username).Scan(&version) != nil {
		return c.Stale
	}
	if from != to {
		claim := u.Names[from]
		if claim.Holder != k || !claim.Until.Equal(a.At.UTC().AddDate(0, 0, 30)) {
			return c.Stale
		}
		const keep = `INSERT INTO authority.private_name AS held(environment,username,account_id,generation,until_at)
   VALUES('staging',$1,$2,$3,$4) ON CONFLICT(environment,username) DO UPDATE
   SET account_id=EXCLUDED.account_id,generation=EXCLUDED.generation,until_at=EXCLUDED.until_at
   WHERE (held.account_id,held.generation)=($2,$3) OR held.until_at<=$5`
		if err := privateWrite(ctx, tx, keep, from, k.ID, k.Generation, claim.Until, a.At); err != nil {
			return err
		}
		const release = `DELETE FROM authority.private_name WHERE environment='staging' AND username=$1
   AND ((account_id,generation)=($2,$3) OR until_at<=$4)`
		if _, err := tx.ExecContext(ctx, release, to, k.ID, k.Generation, a.At); err != nil {
			return c.Unavailable
		}
	}
	if old.Name == next.Name && old.Username == next.Username {
		return nil
	}
	const save = `UPDATE d1.accounts SET label=$4,username=$5,version=version+1
  WHERE id=$1 AND generation=$2 AND version=$3 AND status='active' AND label=$6 AND username=$7`
	return privateWrite(ctx, tx, save, k.ID, k.Generation, version, next.Name, next.Username, old.Name, old.Username)
}

func (s *PrivateAccount) SaveProfile(ctx context.Context, tx *sql.Tx, a c.Actor, version uint64, u p.Update) (bool, error) {
	if s == nil {
		return false, c.Unavailable
	}
	b := s.run.Load()
	d, locked, err := b.directory(ctx, tx, a, nil)
	if err != nil {
		return false, err
	}
	old := d.People[a.Key()]
	if old.Version != version || u.Person.Version != version+1 {
		return false, c.Stale
	}
	want := old
	want.Version, want.Name, want.Username, want.Avatar, want.Bio = version+1, u.Person.Name, u.Person.Username, u.Person.Avatar, u.Person.Bio
	if !reflect.DeepEqual(want, u.Person) {
		return false, c.Denied
	}
	if err = b.approve(ctx, tx, a, accountEdit{"profile", locked, want.Version}, profileIntent(u)); err != nil {
		return false, err
	}
	if err = b.swapLink(ctx, tx, a, "avatar", old.Avatar, want.Avatar); err != nil {
		return false, err
	}
	if err = storeAccountName(ctx, tx, a, old, u); err != nil {
		return false, err
	}
	return b.store(ctx, tx, a, locked, want)
}
