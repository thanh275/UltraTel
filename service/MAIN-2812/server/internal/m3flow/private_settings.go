package m3flow

import (
	"context"
	"database/sql"
	c "ultratel.local/chat/internal/chatcore"
	p "ultratel.local/chat/internal/profile"
)

func (s *PrivateAccount) Settings(ctx context.Context, tx *sql.Tx, a c.Actor, value p.Settings) (p.Directory, error) {
	if s == nil {
		return p.Directory{}, c.Unavailable
	}
	b := s.run.Load()
	d, locked, err := b.directory(ctx, tx, a, nil)
	if err != nil {
		return p.Directory{}, err
	}
	next, err := d.SaveSettings(a, value.Revision, value)
	if err != nil {
		return p.Directory{}, err
	}
	e := accountEdit{"settings", locked, next.Revision}
	if err = b.stage(ctx, tx, a, e, accountIntent{Direct: privateHash(next)}); err != nil {
		return p.Directory{}, err
	}
	if next.Wallpaper != "" {
		if err = b.attest(ctx, tx, a, "wallpaper", next.Wallpaper, value.Revision); err != nil {
			return p.Directory{}, err
		}
	}
	return d, nil
}

func (s *PrivateAccount) SaveSettings(ctx context.Context, tx *sql.Tx, a c.Actor, version uint64, value p.Settings) (bool, error) {
	if s == nil {
		return false, c.Unavailable
	}
	b := s.run.Load()
	d, locked, err := b.directory(ctx, tx, a, nil)
	if err != nil {
		return false, err
	}
	owner := d.People[a.Key()]
	if owner.Settings.Revision != version || value.Revision != version+1 {
		return false, c.Stale
	}
	if err = b.approve(ctx, tx, a, accountEdit{"settings", locked, value.Revision}, privateHash(value)); err != nil {
		return false, err
	}
	if err = b.swapLink(ctx, tx, a, "wallpaper", owner.Settings.Wallpaper, value.Wallpaper); err != nil {
		return false, err
	}
	owner.Settings = value
	return b.store(ctx, tx, a, locked, owner)
}
